import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * Generates ephemeral sandbox cryptographic material (ML-DSA-65 + ECDSA P-384 signing/response keys
 * and TLS 1.3 mTLS PKCS#12 keystores/truststores) and writes SQL registration statements for all
 * configured sandbox participants. Zero hard-coded participant IDs, passwords, or validity windows.
 */
public final class SandboxKeygen {
    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("Usage: java sandbox/SandboxKeygen.java <outDir> <tlsHost> <tlsIp> <validDays> <participantsSpec>");
            System.exit(2);
        }
        Path outDir = Path.of(args[0]);
        String tlsHost = args[1];
        String tlsIp = args[2];
        int validDays = Integer.parseInt(args[3]);
        String participantsSpec = args[4];
        if (validDays < 1 || validDays > 3650) {
            throw new IllegalArgumentException("validDays out of range: " + validDays);
        }

        Files.createDirectories(outDir);
        byte[] passBytes = new byte[24];
        new SecureRandom().nextBytes(passBytes);
        String storePass = Base64.getUrlEncoder().withoutPadding().encodeToString(passBytes);
        writeOwnerOnly(outDir.resolve("store.pass"), storePass.getBytes(StandardCharsets.US_ASCII));

        byte[] dbPassBytes = new byte[18];
        new SecureRandom().nextBytes(dbPassBytes);
        String dbPass = Base64.getUrlEncoder().withoutPadding().encodeToString(dbPassBytes);
        writeOwnerOnly(outDir.resolve("db.pass"), dbPass.getBytes(StandardCharsets.US_ASCII));

        var sans = new java.util.LinkedHashSet<String>();
        sans.add("DNS:localhost");
        sans.add("IP:127.0.0.1");
        if (!tlsHost.isBlank()) sans.add("DNS:" + tlsHost);
        if (!tlsIp.isBlank()) sans.add("IP:" + tlsIp);
        generateCert(outDir, "server", "SAN=" + String.join(",", sans), "EKU=serverAuth", storePass, validDays);
        exportTrust(outDir, "client-trust", "server", storePass);

        StringBuilder sql = new StringBuilder();
        sql.append("BEGIN;\n");
        sql.append("CREATE ROLE sandbox_witness LOGIN IN ROLE ipn_witness NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD '")
            .append(dbPass).append("';\n");
        sql.append("CREATE ROLE sandbox_authority LOGIN IN ROLE ipn_authority NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD '")
            .append(dbPass).append("';\n");

        List<String> validTypes = List.of("BANK", "MOBILE_MONEY", "SAVINGS_AND_LOANS", "RURAL_BANK", "MICROFINANCE");
        List<String> parsedIds = new ArrayList<>();
        for (String entry : participantsSpec.split(";")) {
            String trimmed = entry.trim();
            if (trimmed.isEmpty()) continue;
            String[] parts = trimmed.split(":", 4);
            if (parts.length != 4) {
                throw new IllegalArgumentException("Invalid participant entry (expected ID:TYPE:NAME:LIQUIDITY): " + trimmed);
            }
            String id = parts[0].trim();
            String type = parts[1].trim();
            String displayName = parts[2].trim();
            if (!id.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,31}")) {
                throw new IllegalArgumentException("Invalid participant ID: " + id);
            }
            if (!validTypes.contains(type)) {
                throw new IllegalArgumentException("Invalid institution_type '" + type + "' for " + id + "; allowed: " + validTypes);
            }
            String slug = id.toLowerCase().replace('-', '_');
            String login = "sbx_gw_" + slug;
            parsedIds.add(id);

            generateCert(outDir, "client-" + slug, "SAN=URI:urn:elepay:participant:" + id, "EKU=clientAuth", storePass, validDays);
            exportTrust(outDir, "gateway-trust-" + slug, "client-" + slug, storePass);

            X509Certificate cert = (X509Certificate) loadStore(outDir.resolve("client-" + slug + ".p12"), storePass).getCertificate("client-" + slug);
            String fp = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));

            KeyPair pq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            KeyPair ec = ecKeyPair();
            writeOwnerOnly(outDir.resolve("participant-" + slug + "-pq.key"), pq.getPrivate().getEncoded());
            writeOwnerOnly(outDir.resolve("participant-" + slug + "-ec.key"), ec.getPrivate().getEncoded());
            Files.write(outDir.resolve("participant-" + slug + "-pq.spki"), pq.getPublic().getEncoded());
            Files.write(outDir.resolve("participant-" + slug + "-ec.spki"), ec.getPublic().getEncoded());

            KeyPair rpq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            KeyPair rec = ecKeyPair();
            writeOwnerOnly(outDir.resolve("resp-" + slug + "-pq.pk8"), rpq.getPrivate().getEncoded());
            writeOwnerOnly(outDir.resolve("resp-" + slug + "-ec.pk8"), rec.getPrivate().getEncoded());
            Files.write(outDir.resolve("resp-" + slug + "-pq.pub"), rpq.getPublic().getEncoded());
            Files.write(outDir.resolve("resp-" + slug + "-ec.pub"), rec.getPublic().getEncoded());

            sql.append("INSERT INTO participants(id,display_name,institution_type) VALUES ('")
                .append(id).append("','").append(displayName.replace("'", "''")).append("','").append(type).append("');\n");
            sql.append("INSERT INTO participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES('")
                .append(fp).append("','").append(id).append("',now()-interval '1 hour',now()+interval '").append(validDays).append(" days');\n");
            sql.append("INSERT INTO participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES('")
                .append(id).append("','sandbox-1',decode('").append(hex(pq.getPublic())).append("','hex'),decode('")
                .append(hex(ec.getPublic())).append("','hex'),now()-interval '1 hour',now()+interval '").append(validDays).append(" days');\n");
            sql.append("CREATE ROLE ").append(login)
                .append(" LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 6 PASSWORD '")
                .append(dbPass).append("';\n");
            sql.append("INSERT INTO gateway_principals(login,participant) VALUES('").append(login).append("','").append(id).append("');\n");
            sql.append("INSERT INTO gateway_response_keys(participant,login,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES('")
                .append(id).append("','").append(login).append("','resp-1',decode('").append(hex(rpq.getPublic())).append("','hex'),decode('")
                .append(hex(rec.getPublic())).append("','hex'),now()-interval '1 hour',now()+interval '").append(validDays).append(" days');\n");
        }
        if (parsedIds.isEmpty()) {
            throw new IllegalArgumentException("No participants configured in SANDBOX_PARTICIPANTS");
        }
        sql.append("COMMIT;\n");
        writeOwnerOnly(outDir.resolve("register-participants.sql"), sql.toString().getBytes(StandardCharsets.UTF_8));
        System.out.println("Generated ephemeral sandbox keys and SQL for " + parsedIds.size() + " participants: " + String.join(", ", parsedIds));
    }

    private static KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
        return g.generateKeyPair();
    }

    private static String hex(PublicKey k) {
        return HexFormat.of().formatHex(k.getEncoded());
    }

    private static void writeOwnerOnly(Path p, byte[] data) throws IOException {
        Files.write(p, data);
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
    }

    private static void generateCert(Path dir, String alias, String san, String eku, String pass, int days) throws Exception {
        run("keytool", "-genkeypair", "-alias", alias, "-keyalg", "EC", "-groupname", "secp384r1",
            "-sigalg", "SHA384withECDSA", "-dname", "CN=" + alias + ",O=ELEPAY-IPN-SANDBOX",
            "-validity", String.valueOf(days), "-storetype", "PKCS12",
            "-keystore", dir.resolve(alias + ".p12").toString(),
            "-storepass", pass, "-keypass", pass,
            "-ext", san, "-ext", eku);
    }

    private static void exportTrust(Path dir, String trustName, String certAlias, String pass) throws Exception {
        Path cer = dir.resolve(certAlias + ".cer");
        run("keytool", "-exportcert", "-alias", certAlias,
            "-keystore", dir.resolve(certAlias + ".p12").toString(), "-storepass", pass, "-file", cer.toString());
        run("keytool", "-importcert", "-noprompt", "-alias", certAlias, "-file", cer.toString(),
            "-storetype", "PKCS12", "-keystore", dir.resolve(trustName + ".p12").toString(), "-storepass", pass);
        Files.deleteIfExists(cer);
    }

    private static KeyStore loadStore(Path path, String pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(path)) {
            ks.load(in, pass.toCharArray());
        }
        return ks;
    }

    private static void run(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IOException("Command failed: " + String.join(" ", cmd) + "\n" + out);
        }
    }
}
