import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Properties;

/** Run only from the trusted workflow revision. Never load APK code or Gradle. */
public final class SignRelease {
    private static String field(Properties properties, String name) {
        String value = properties.getProperty(name);
        if (value == null || value.isEmpty() || value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
            throw new IllegalArgumentException();
        }
        return value;
    }

    // Inputs are sent over a private pipe, never as command-line options.
    private static void sign(String[] args) throws Exception {
        if (args.length != 4) throw new IllegalArgumentException();
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        byte[] key = Base64.getDecoder().decode(input.readLine());
        Properties properties = new Properties();
        properties.load(new ByteArrayInputStream(Base64.getDecoder().decode(input.readLine())));
        String alias = field(properties, "ALIAS_NAME");
        String passwords = field(properties, "KEYSTORE_PASS") + "\n" + field(properties, "ALIAS_PASS") + "\n";
        Path dir = Path.of(args[3]);
        Path file = dir.resolve("release.keystore");
        Files.createFile(file);
        try {
            Files.write(file, key);
            ProcessBuilder builder = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Xmx192m", "-XX:ActiveProcessorCount=2", "-XX:TieredStopAtLevel=1",
                "-Djava.io.tmpdir=" + dir, "-jar", args[0], "sign",
                "--ks", file.toString(), "--ks-key-alias", alias, "--ks-pass", "stdin", "--key-pass", "stdin",
                "--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
                "--v3-signing-enabled", "false", "--v4-signing-enabled", "false", "--out", args[2], args[1]);
            builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            builder.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = builder.start();
            try {
                try (OutputStream out = p.getOutputStream()) {
                    out.write(passwords.getBytes(StandardCharsets.UTF_8));
                }
                if (p.waitFor() != 0) throw new IllegalStateException();
            } finally {
                p.destroy();
            }
        } finally {
            Files.deleteIfExists(file);
        }
    }

    public static void main(String[] args) {
        try {
            sign(args);
        } catch (Throwable failure) {
            System.err.println("Android release signing failed.");
            System.exit(1);
        }
    }
}
