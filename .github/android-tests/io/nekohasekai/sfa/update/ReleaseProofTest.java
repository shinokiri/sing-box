package io.nekohasekai.sfa.update;

import org.junit.Test;
import static org.junit.Assert.*;

public final class ReleaseProofTest {
    private static final String HASH = ReleaseProof.hex(new byte[32]);
    private static final String NONCE = HASH.substring(0, 32);

    @Test public void filterNewerReleases() {
        assertTrue(ReleaseProof.upgrade(2, 22, "1.1-beta.4-udpflow.2", HASH, 21));
        for (int api : new int[]{0, 1, 3}) {
            assertFalse(ReleaseProof.upgrade(api, 22, "1.1", HASH, 21));
        }
        assertFalse(ReleaseProof.upgrade(2, 21, "1.1", HASH, 21));
        assertFalse(ReleaseProof.upgrade(2, 20, "1.1", HASH, 21));
        assertFalse(ReleaseProof.upgrade(2, 22, "1.1", HASH + "0", 21));
        assertFalse(ReleaseProof.upgrade(2, 22, "bad name", HASH, 21));
        assertFalse(ReleaseProof.upgrade(2, 22, "", HASH, 21));
        assertFalse(ReleaseProof.upgrade(2, 22, "1.1", null, 21));
    }

    @Test public void answerBindsLiveStateAndNonce() {
        assertEquals("SFA-GUARD-2 " + NONCE + " 21 12000 " + HASH,
            ReleaseProof.answer(NONCE, 21, 12000, HASH, HASH));
        assertEquals("", ReleaseProof.answer(NONCE, 21, 12000, HASH, "ordinary"));
        assertEquals("", ReleaseProof.answer(NONCE, 21, 12000, "", ""));
        assertEquals("", ReleaseProof.answer(NONCE, 21, 12000, HASH, "f" + HASH.substring(1)));
        assertEquals("", ReleaseProof.answer(NONCE, 21, 9999, HASH, HASH));
        assertEquals("", ReleaseProof.answer("test", 21, 12000, HASH, HASH));
        assertEquals("", ReleaseProof.answer(NONCE, 0, 12000, HASH, HASH));
    }

    @Test public void discardStaleStatusOnRelease() {
        EgressWindow w = new EgressWindow();
        Object owned = new Object();
        assertEquals("", w.liveDigest());
        assertTrue(w.claimService(owned, () -> { w.releaseService(owned); return HASH; }));
        assertEquals("", w.liveDigest());
        assertTrue(w.claimService(owned, () -> HASH));
        w.releaseService(new Object());
        assertEquals(HASH, w.liveDigest());
        w.releaseService(owned);
        assertEquals("", w.liveDigest());
    }

    @Test public void serviceEditAndUpgradeAreExclusive() {
        EgressWindow w=new EgressWindow();
        Object owned=new Object(), foreign=new Object();
        assertFalse(w.running());
        assertTrue(w.beginEdit(1));
        assertFalse(w.claimService(owned, () -> "live"));
        assertFalse(w.beginEdit(2));
        assertFalse(w.prove(2,true));
        assertFalse(w.begin(2,false,true));
        w.endEdit();
        assertTrue(w.claimService(owned, () -> "live"));
        assertFalse(w.claimService(foreign, () -> "next"));
        w.releaseService(foreign);
        assertTrue(w.running());
        assertFalse(w.beginEdit(3));
        assertTrue(w.prove(4,true));
        w.releaseService(owned);
        assertFalse(w.running());
        assertFalse(w.beginEdit(30003));
        assertTrue(w.begin(30004,false,false));
        assertFalse(w.claimService(owned, () -> "live"));
        assertFalse(w.beginEdit(30005));
        w.finish();
        assertTrue(w.beginEdit(30006));
        w.endEdit();
        assertTrue(w.claimService(foreign, () -> "next"));
        assertTrue(w.begin(30007,false,false));
        w.releaseService(foreign);
        assertFalse(w.running());
        assertFalse(w.claimService(owned, () -> "live"));
        w.finish();
        assertTrue(w.claimService(owned, () -> "live"));
    }

    @Test public void installerDoesNotInterruptProtectedSessions() {
        EgressWindow w=new EgressWindow();
        assertTrue(w.prove(1,false));
        assertFalse(w.begin(2,true,false));
        assertTrue(w.begin(3,true,true));
        assertFalse(w.prove(4,true));
        assertFalse(w.begin(4,false,false));
        w.finish();
        assertTrue(w.prove(5,true));
        assertFalse(w.begin(6,false,true));
        assertTrue(w.prove(29000,true));
        assertFalse(w.begin(30006,false,false));
        assertFalse(w.begin(58999,false,false));
        assertTrue(w.begin(59000,false,false));
        assertFalse(w.prove(60000,false));
    }
}
