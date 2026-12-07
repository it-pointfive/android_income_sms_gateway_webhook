package tech.bogomolov.incomingsmsgateway;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-JVM tests for the delivery-path hardening in {@link Request}: bad URLs and
 * non-string header values must yield RESULT_ERROR (so the worker can store the
 * message) instead of throwing and crashing the worker, and the replay-resistant
 * timestamped signature must follow its documented contract.
 */
public class RequestRobustnessTest {

    @Test
    public void testMalformedUrlDoesNotCrashOnHeadersOrSigning() {
        Request request = new Request("not a url", "{}");

        request.setJsonHeaders("{\"X-Token\":\"abc\"}");
        request.setSignatureHeader("secret", "{}");

        assertEquals(Request.RESULT_ERROR, request.execute());
    }

    @Test
    public void testNonHttpSchemeIsAnErrorNotACrash() {
        Request request = new Request("ftp://example.com/file", "{}");

        request.setJsonHeaders("{\"X-Token\":\"abc\"}");

        assertEquals(Request.RESULT_ERROR, request.execute());
    }

    @Test
    public void testNumericAndBooleanHeaderValuesDoNotThrow() {
        Request request = new Request("https://example.com", "{}");

        // Used to throw ClassCastException from a (String) cast.
        request.setJsonHeaders("{\"X-Id\":5,\"X-Flag\":true,\"X-Obj\":{\"a\":1},\"X-Null\":null}");
    }

    @Test
    public void testTimestampedSignatureCoversTimestampAndBody() throws Exception {
        String secret = "secret";
        String body = "{\"text\":\"hi\"}";
        long ts = 1765000000L;

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String expected = Request.convertByteToHexadecimal(
                mac.doFinal((ts + "." + body).getBytes(StandardCharsets.UTF_8)));

        assertEquals(expected, Request.computeTimestampedHmacSha256Hex(secret, ts, body));
    }

    @Test
    public void testTimestampedSignatureChangesWithTimestamp() throws Exception {
        String body = "{\"text\":\"hi\"}";

        assertFalse(Request.computeTimestampedHmacSha256Hex("s", 1L, body)
                .equals(Request.computeTimestampedHmacSha256Hex("s", 2L, body)));
    }

    @Test
    public void testCleartextUrlDetection() {
        assertTrue(ForwardingConfigDialog.isCleartextUrl("http://192.168.1.10/hook"));
        assertTrue(ForwardingConfigDialog.isCleartextUrl("  HTTP://example.com"));
        assertFalse(ForwardingConfigDialog.isCleartextUrl("https://example.com"));
        assertFalse(ForwardingConfigDialog.isCleartextUrl(""));
        assertFalse(ForwardingConfigDialog.isCleartextUrl(null));
    }

    @Test
    public void testOnlyTransientStatusesAreRetried() {
        assertTrue(Request.isRetryableStatus(408));
        assertTrue(Request.isRetryableStatus(429));
        assertTrue(Request.isRetryableStatus(500));
        assertTrue(Request.isRetryableStatus(503));
        assertFalse(Request.isRetryableStatus(400));
        assertFalse(Request.isRetryableStatus(401));
        assertFalse(Request.isRetryableStatus(404));
        assertFalse(Request.isRetryableStatus(302));
    }

    @Test
    public void testRedactUrlKeepsOnlySchemeAndHost() throws Exception {
        assertEquals("https://api2.cursor.sh/…", Request.redactUrl(
                new java.net.URL("https://api2.cursor.sh/automations/webhook/secret-id?token=x")));
    }

    @Test
    public void testOnlyTls12And13AreEnabled() {
        String[] result = tech.bogomolov.incomingsmsgateway.SSLSocketFactory.TLSSocketFactory
                .modernProtocols(new String[]{"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"});
        org.junit.Assert.assertArrayEquals(new String[]{"TLSv1.2", "TLSv1.3"}, result);
    }

    @Test
    public void testNoModernProtocolLeavesDefaults() {
        assertEquals(0, tech.bogomolov.incomingsmsgateway.SSLSocketFactory.TLSSocketFactory
                .modernProtocols(new String[]{"SSLv3", "TLSv1"}).length);
    }
}
