package io.nekohasekai.sfa.update;

import org.junit.Test;

import static org.junit.Assert.*;

public final class EgressSampleProofTest {
    private static final String HASH = ReleaseProof.hex(new byte[32]);
    private static final String NONCE = HASH.substring(0, 32);
    private static final String LIVE = "XXXDDDDDDFFPRRRDDD";
    private static String[] ask(String list) {
        return new String[] {"sfa-samples-v1", NONCE, "example.a", "11000", list};
    }

    @Test public void exactBatchAndNoNames() {
        String[] request = ask("one.invalid,two.invalid");
        String result = EgressSampleProof.answer(request, 77, HASH, LIVE);
        assertTrue(result.startsWith("SFA-SAMPLES-1 " + NONCE + " 77 11000 " + HASH + " "));
        assertTrue(result.endsWith(" " + LIVE));
        assertFalse(result.contains("example"));
        assertFalse(result.contains("invalid"));
        assertEquals(7, result.split(" ").length);
        assertNotEquals(result, EgressSampleProof.answer(ask("two.invalid,one.invalid"), 77, HASH, LIVE));
        request[2] = "example.b";
        assertNotEquals(result, EgressSampleProof.answer(request, 77, HASH, LIVE));
        assertEquals("", EgressSampleProof.answer(request, 77, HASH, LIVE.substring(1)));
        assertEquals("", EgressSampleProof.answer(request, 77, HASH, LIVE.replace('X','*')));
        assertEquals("", EgressSampleProof.answer(request, 77, "ordinary", LIVE));
        assertEquals("", EgressSampleProof.answer(request, 0, HASH, LIVE));
    }

    @Test public void rejectMalformedRequests() {
        String[] request = ask("one.invalid");
        assertTrue(EgressSampleProof.valid(request));
        for (String v : new String[]{"", "x..invalid", ":1", "1.2.3.4", "-a.invalid", "a-.invalid", "one.invalid,",
                "Example.Invalid", "x.invalid\nz.invalid", "a.invalid.", "test", "a.invalid,b", "a.invalid, b.invalid",
                "one.invalid,".repeat(32)+"last.invalid", "x".repeat(64)+".invalid"}) {
            assertFalse(v, EgressSampleProof.valid(ask(v)));
        }
        assertFalse(EgressSampleProof.valid(null));
        for (int i = 0; i < request.length; i++) {
            String[] copy = request.clone();
            copy[i] = "";
            assertFalse(EgressSampleProof.valid(copy));
        }
        request[0] = "sfa-hold-v2";
        assertFalse(EgressSampleProof.valid(request));
    }
}
