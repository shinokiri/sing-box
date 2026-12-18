package tun

import (
	"bytes"
	"context"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

const (
	pendingFlowLimit   = 64
	pendingPacketLimit = 128
	pendingByteLimit   = 4 << 20
)

type asyncFlowState struct {
	ctx     context.Context
	handler ContextFlowHandler
	accept  func([]byte, ForwardFrameMeta)
	pending map[flowKey]*pendingFlow
	workers int
	bytes   int
}

type pendingFlow struct {
	key     flowKey
	ctx     context.Context
	cancel  context.CancelFunc
	packets []heldPacket
	count   int
	bytes   int // Includes the batch currently being delivered to the stack.
}

// EnableAsyncFlow must be called before dispatch starts. Only the first
// verdict for a tuple runs on a worker; established flows keep the inline path.
// accept delivers an owned packet to the ordinary stack without redispatching
// it here. It must finish using the packet before returning.
func (d *ForwardDispatcher) EnableAsyncFlow(ctx context.Context, accept func([]byte)) {
	d.enableAsyncFlow(ctx, func(packet []byte, _ ForwardFrameMeta) { accept(packet) })
}

func (d *ForwardDispatcher) enableAsyncFlow(ctx context.Context, accept func([]byte, ForwardFrameMeta)) {
	if d == nil {
		return
	}
	handler, loaded := d.handler.(ContextFlowHandler)
	if !loaded {
		return
	}
	d.async = &asyncFlowState{
		ctx: ctx, handler: handler, accept: accept,
		pending: make(map[flowKey]*pendingFlow),
	}
}

func (d *ForwardDispatcher) enqueuePendingPacket(p *pendingFlow, raw []byte, parsed *forwardPacket) bool {
	if p.count >= pendingPacketLimit || len(raw) > pendingByteLimit-d.async.bytes {
		d.logger.Trace("pending flow queue full, dropping packet")
		return false
	}
	// The TUN/gVisor caller may immediately reuse its packet storage.
	held := heldPacket{packet: bytes.Clone(raw), transportLength: len(parsed.transport)}
	if parsed.frameMeta != nil {
		held.meta = *parsed.frameMeta
	}
	p.packets = append(p.packets, held)
	p.count++
	p.bytes += len(raw)
	d.async.bytes += len(raw)
	return true
}

func (d *ForwardDispatcher) startPendingFlow(key flowKey, raw []byte, parsed *forwardPacket) {
	if d.async.ctx.Err() != nil {
		return
	}
	if d.async.workers >= pendingFlowLimit || len(raw) > pendingByteLimit-d.async.bytes {
		d.logger.Trace("pending flow limit reached, dropping packet")
		return
	}
	ctx, cancel := context.WithCancel(d.async.ctx)
	p := &pendingFlow{key: key, ctx: ctx, cancel: cancel}
	d.enqueuePendingPacket(p, raw, parsed)
	d.async.pending[key] = p
	d.async.workers++
	go d.resolvePendingFlow(p)
}

func (d *ForwardDispatcher) resolvePendingFlow(p *pendingFlow) {
	defer func() {
		p.cancel()
		d.access.Lock()
		if d.async.pending[p.key] == p {
			delete(d.async.pending, p.key)
		}
		d.async.workers--
		d.async.bytes -= p.bytes
		p.packets = nil
		p.bytes = 0
		p.count = 0
		d.access.Unlock()
	}()
	// Reset/close cancel the first packet without recycling its bytes while
	// the handler may still be reading them. It stays charged to the budget.
	d.access.Lock()
	first := p.packets[0]
	d.access.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	verdict := d.judgePendingPacket(p.ctx, first)
	installed, exhausted := false, false
	for {
		d.access.Lock()
		if d.returnPath.closed.Load() || p.ctx.Err() != nil || d.async.pending[p.key] != p {
			d.access.Unlock()
			return
		}
		if verdict.RouteExpired() {
			if entry := d.table[p.key]; entry != nil {
				d.removeEntry(p.key, entry, FlowCloseReset)
			}
			first = p.packets[0]
			d.access.Unlock()
			verdict = d.judgePendingPacket(p.ctx, first)
			installed, exhausted = false, false
			continue
		}
		// A blocked writeback can leave new packets queued past the rejection
		// deadline. Re-resolve instead of reinstalling the old failure verdict.
		if installed && verdict.RejectTimeout > 0 {
			entry := d.table[p.key]
			if entry == nil || d.entryExpired(entry, d.now()) {
				if entry != nil {
					d.removeEntry(p.key, entry, FlowCloseTimeout)
				}
				first = p.packets[0]
				d.access.Unlock()
				verdict = d.judgePendingPacket(p.ctx, first)
				installed, exhausted = false, false
				continue
			}
		}
		packets := p.packets
		p.packets = nil
		dns := verdict.Action == ActionHijackDNS && p.key.protocol == uint8(header.UDPProtocolNumber)
		var deferred []heldPacket
		var size int
		for i := range packets {
			held := &packets[i]
			raw := held.packet
			size += len(raw)
			current := held.parse()
			if dns && !current.fragment {
				deferred = append(deferred, *held)
				continue
			}
			var handled bool
			if exhausted {
				d.stageReject(&current)
				handled = true
			} else if entry := d.table[p.key]; installed && entry != nil {
				handled = d.handleHit(entry, &current, raw, d.now())
			} else {
				handled, exhausted = d.installVerdict(p.key, &current, raw, verdict)
				installed = true
			}
			if !handled {
				deferred = append(deferred, *held)
			}
			if current.fragment {
				deferred = append(deferred, d.resolveFragments(&current, p.key, handled, d.now())...)
			}
		}
		replies := d.flushPackets()
		d.access.Unlock()
		if p.ctx.Err() != nil {
			return
		}
		d.writeBackPackets(replies)
		// DNS may answer inline, and ordinary UDP/TCP handling may connect.
		// Keep both outside access, retaining the packet budget and pending
		// entry until delivery so new packets cannot overtake this batch.
		for i := range deferred {
			held := &deferred[i]
			if p.ctx.Err() != nil || d.returnPath.closed.Load() {
				return
			}
			if dns {
				current := held.parse()
				if !current.fragment {
					d.hijackDNSPacket(&current)
					continue
				}
			}
			d.async.accept(held.packet, held.meta)
		}
		d.access.Lock()
		p.count -= len(packets)
		p.bytes -= size
		d.async.bytes -= size
		if len(p.packets) == 0 {
			if d.async.pending[p.key] == p {
				delete(d.async.pending, p.key)
			}
			d.access.Unlock()
			return
		}
		d.access.Unlock()
	}
}

func (d *ForwardDispatcher) judgePendingPacket(ctx context.Context, first heldPacket) FlowVerdict {
	packet := first.parse()
	var payload []byte
	if packet.protocol == uint8(header.UDPProtocolNumber) {
		payload = header.UDP(packet.transport).Payload()
	}
	return d.async.handler.JudgeFlowContext(ctx, packet.protocol, packet.source, packet.destination, payload)
}

// Canceled workers remain charged until their handlers return, so repeated
// resets cannot multiply live lookups. Caller holds access.
func (d *ForwardDispatcher) cancelPendingFlows() {
	if d.async != nil {
		for key, pending := range d.async.pending {
			pending.cancel()
			delete(d.async.pending, key)
		}
	}
}
