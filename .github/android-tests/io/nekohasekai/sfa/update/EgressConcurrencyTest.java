package io.nekohasekai.sfa.update;

import org.junit.Test;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class EgressConcurrencyTest {
    private static final int ROUNDS = 300;
    private static final int[][] PAIRS = {
        {0,1}, // Protected session and manual update
        {0,2}, // Protected session and edit
        {1,2}, // Update and edit
        {2,3}, // Edit and service startup
        {1,1}, // Two installers
        {3,3}, // Two services
        {0,4}, // Protected session and background update
    };

    private static boolean tryEnter(EgressWindow window, int action) {
        switch (action) {
            case 0: return window.prove(100L, true);
            case 1: return window.begin(100L, false, false);
            case 2: return window.beginEdit(100L);
            case 3: return window.claimService(new Object(), () -> "");
            case 4: return window.begin(100L, true, true);
            default: throw new AssertionError();
        }
    }

    private volatile EgressWindow current;
    private final AtomicInteger successes = new AtomicInteger();
    private final CyclicBarrier start = new CyclicBarrier(3);
    private final CyclicBarrier done = new CyclicBarrier(3);

    private Thread contender(final int side) {
        Thread worker = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    for (int[] pair : PAIRS) {
                        for (int round=0; round<ROUNDS; ++round) {
                            start.await(12, TimeUnit.SECONDS);
                            if (tryEnter(current, pair[side])) successes.incrementAndGet();
                            done.await(12, TimeUnit.SECONDS);
                        }
                    }
                } catch (Exception failure) {
                    throw new AssertionError(failure);
                }
            }
        });
        worker.setDaemon(true);
        worker.start();
        return worker;
    }

    @Test public void conflictingRequestsCannotBothWin() throws Exception {
        Thread first = contender(0), second = contender(1);
        for (int[] pair : PAIRS) {
            for (int round=0; round<ROUNDS; ++round) {
                current = new EgressWindow();
                successes.set(0);
                start.await(12, TimeUnit.SECONDS);
                done.await(12, TimeUnit.SECONDS);
                if (successes.get()!=1) {
                    throw new AssertionError("Unexpected approvals for " + pair[0] + " and " + pair[1]);
                }
            }
        }
        first.join(12000);
        second.join(12000);
        if (first.isAlive() || second.isAlive()) throw new AssertionError("Concurrent check did not finish");
    }
}
