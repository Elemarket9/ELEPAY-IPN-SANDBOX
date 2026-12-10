import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.portal.PortalReads;
import com.elepay.ipn.proof.ParticipantClient;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Open-sandbox web hub (/) and live ELEPAY-IPN institutional portal (/portal).
 * Connects to a live sandbox participant gateway over TLS 1.3 mTLS + ML-DSA-65/ECDSA signatures
 * using PortalReads.forClient(...) — zero database access, zero hard-coded settings, and zero
 * private key paths exposed in /api/sandbox/info.
 */
public final class SandboxPortal {
    private static final Map<String, Path> PUBLIC_ASSETS = Map.of(
        "/", Path.of("sandbox", "web", "index.html"),
        "/index.html", Path.of("sandbox", "web", "index.html"),
        "/sandbox.css", Path.of("sandbox", "web", "sandbox.css"),
        "/sandbox.js", Path.of("sandbox", "web", "sandbox.js"),
        "/portal", Path.of("portals", "index.html"),
        "/portal/", Path.of("portals", "index.html"),
        "/portal.css", Path.of("portals", "portal.css"),
        "/portal.js", Path.of("portals", "portal.js"),
        "/portal-model.mjs", Path.of("portals", "portal-model.mjs")
    );
    private static final Map<String, PortalReads.Read> READS = Map.of(
        "/read/liquidity", PortalReads.Read.LIQUIDITY,
        "/read/events", PortalReads.Read.EVENTS,
        "/read/risk", PortalReads.Read.RISK,
        "/read/alerts", PortalReads.Read.LIQUIDITY_ALERTS,
        "/read/directory", PortalReads.Read.DIRECTORY
    );
    private static final Map<String, PortalReads.Inquiry> INQUIRIES = Map.of(
        "/inquiry/request", PortalReads.Inquiry.REQUEST,
        "/inquiry/review", PortalReads.Inquiry.REVIEW,
        "/inquiry/finality", PortalReads.Inquiry.FINALITY,
        "/inquiry/claimStatus", PortalReads.Inquiry.CLAIM_STATUS,
        "/inquiry/claimResult", PortalReads.Inquiry.CLAIM_RESULT,
        "/inquiry/claimLocalDispatch", PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH
    );
    private static final Pattern INQUIRY_BODY = Pattern.compile("\\{\"kind\":\"([a-zA-Z]+)\",\"reference\":\"([0-9a-f-]{36})\"\\}");
    private static final Pattern PARTICIPANT_ENTRY = Pattern.compile(
        "\\{\"id\":\"([^\"]+)\",\"type\":\"([^\"]+)\",\"name\":\"([^\"]+)\",\"gatewayUrl\":\"([^\"]+)\",\"initialLiquidityGhs\":\"([^\"]+)\"");

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("Usage: SandboxPortal <bindHost> <port> <participantId> <gatewayUrl> <keysDir> <timeoutSeconds>");
            System.exit(2);
        }
        String bindHost = args[0];
        int port = Integer.parseInt(args[1]);
        String participant = args[2];
        URI gatewayOrigin = URI.create(args[3]);
        Path keysDir = Path.of(args[4]);
        Duration timeout = Duration.ofSeconds(Long.parseLong(args[5]));
        Path manifestPath = keysDir.getParent().resolve("sandbox-manifest.json");
        String slug = participant.toLowerCase().replace('-', '_');
        char[] pass = Files.readString(keysDir.resolve("store.pass"), StandardCharsets.US_ASCII).trim().toCharArray();

        SSLContext ssl = mutualTls(keysDir.resolve("client-" + slug + ".p12"), keysDir.resolve("client-trust.p12"), pass);
        PrivateKey pqPriv = KeyFactory.getInstance("ML-DSA-65").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(keysDir.resolve("participant-" + slug + "-pq.key"))));
        PrivateKey ecPriv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(keysDir.resolve("participant-" + slug + "-ec.key"))));
        PublicKey respPq = KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(keysDir.resolve("resp-" + slug + "-pq.pub"))));
        PublicKey respEc = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(keysDir.resolve("resp-" + slug + "-ec.pub"))));

        ParticipantClient.Signer signer = new ParticipantClient.Signer() {
            @Override public byte[] pq(byte[] input) throws java.security.GeneralSecurityException {
                Signature s = Signature.getInstance("ML-DSA-65"); s.initSign(pqPriv); s.update(input); return s.sign();
            }
            @Override public byte[] ec(byte[] input) throws java.security.GeneralSecurityException {
                Signature s = Signature.getInstance("SHA256withECDSA"); s.initSign(ecPriv); s.update(input); return s.sign();
            }
        };
        Instant validFrom = Instant.now().minus(Duration.ofHours(2));
        Instant validUntil = Instant.now().plus(Duration.ofDays(365));
        ParticipantClient.Trust trust = keyId -> new ParticipantClient.ResponseKey(keyId, respPq, respEc, validFrom, validUntil, false);

        Clock clock = Clock.systemUTC();
        ParticipantClient client = new ParticipantClient(gatewayOrigin, participant, "sandbox-1", SigningDomain.development(), clock, ssl, signer, trust, timeout);
        PortalReads reads = PortalReads.forClient(client, clock);
        String scope = UUID.randomUUID().toString();

        HttpServer server = HttpServer.create(new InetSocketAddress(bindHost, port), 16);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.createContext("/", ex -> {
            try {
                handle(ex, reads, participant, scope, manifestPath);
            } catch (Exception err) {
                err.printStackTrace(System.err);
                send(ex, 503, "application/json", "{\"error\":\"unavailable\"}".getBytes(StandardCharsets.UTF_8));
            } finally {
                ex.close();
            }
        });
        server.start();
        System.out.println("ELEPAY-IPN Sandbox Hub & Portal listening on http://" + bindHost + ":" + port + " (connected to " + participant + " at " + gatewayOrigin + ")");
    }

    private static void handle(HttpExchange x, PortalReads reads, String participant, String scope, Path manifestPath) throws Exception {
        String method = x.getRequestMethod();
        String path = x.getRequestURI().getPath();
        String query = x.getRequestURI().getRawQuery();

        if ("GET".equals(method) && "/portal/".equals(path)) {
            x.getResponseHeaders().set("Location", "/portal");
            x.sendResponseHeaders(302, -1);
            return;
        }
        if ("GET".equals(method) && PUBLIC_ASSETS.containsKey(path)) {
            Path asset = PUBLIC_ASSETS.get(path);
            String name = asset.getFileName().toString();
            String type = name.endsWith(".html") ? "text/html" : name.endsWith(".css") ? "text/css" : "text/javascript";
            send(x, 200, type, Files.readAllBytes(asset));
            return;
        }
        if ("GET".equals(method) && "/api/sandbox/info".equals(path)) {
            send(x, 200, "application/json", publicSandboxInfo(manifestPath).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("GET".equals(method) && "/session".equals(path)) {
            String session = """
                {"schema":"ipn-portal-session-v1","identity":{"displayName":"%s (Open Sandbox)","scope":"%s"},
                "environment":"open-sandbox","views":["participant"],"endpoints":{"participant":{
                "liquidity":"/read/liquidity","events":"/read/events","risk":"/read/risk",
                "liquidityAlerts":"/read/alerts","directory":"/read/directory"}},
                "inquiries":{"request":"/inquiry/request","review":"/inquiry/review","finality":"/inquiry/finality",
                "claimStatus":"/inquiry/claimStatus","claimResult":"/inquiry/claimResult","claimLocalDispatch":"/inquiry/claimLocalDispatch"}}
                """.formatted(participant, scope);
            send(x, 200, "application/json", session.getBytes(StandardCharsets.UTF_8));
            return;
        }
        if (!scope.equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Scope"))) {
            send(x, 403, "application/json", "{\"error\":\"scope_mismatch\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("GET".equals(method) && READS.containsKey(path)) {
            if (query != null && !query.matches("cursor=(0|[1-9][0-9]{0,18})")) {
                send(x, 400, "application/json", "{\"error\":\"invalid_cursor\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String cursor = query == null ? "0" : query.substring(7);
            send(x, 200, "application/json", reads.section(READS.get(path), scope, cursor).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("POST".equals(method) && INQUIRIES.containsKey(path)) {
            if (!"read-only-inquiry".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))) {
                send(x, 403, "application/json", "{\"error\":\"intent_required\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String body = new String(x.getRequestBody().readNBytes(1024), StandardCharsets.UTF_8);
            var m = INQUIRY_BODY.matcher(body);
            if (!m.matches()) {
                send(x, 400, "application/json", "{\"error\":\"invalid_request\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            send(x, 200, "application/json", reads.inquiry(INQUIRIES.get(path), scope, m.group(2)).getBytes(StandardCharsets.UTF_8));
            return;
        }
        send(x, 404, "application/json", "{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8));
    }

    /** Returns strictly public sandbox metadata (no file paths, keys, keystores, or DB URLs). */
    private static String publicSandboxInfo(Path manifestPath) throws IOException {
        List<String> rows = new ArrayList<>();
        if (Files.isRegularFile(manifestPath)) {
            String raw = Files.readString(manifestPath, StandardCharsets.UTF_8);
            Matcher m = PARTICIPANT_ENTRY.matcher(raw);
            while (m.find()) {
                rows.add("{\"id\":\"" + m.group(1) + "\",\"type\":\"" + m.group(2) + "\",\"name\":\"" + m.group(3) +
                    "\",\"gatewayUrl\":\"" + m.group(4) + "\",\"initialLiquidityGhs\":\"" + m.group(5) + "\"}");
            }
        }
        return "{\"mode\":\"open-sandbox\",\"participants\":[" + String.join(",", rows) + "]}";
    }

    private static SSLContext mutualTls(Path ksPath, Path tsPath, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(ksPath)) { ks.load(in, pass); }
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(tsPath)) { ts.load(in, pass); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }

    private static void send(HttpExchange x, int status, String type, byte[] body) throws IOException {
        var h = x.getResponseHeaders();
        h.set("Content-Type", type + "; charset=utf-8");
        h.set("Cache-Control", "no-store");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        x.sendResponseHeaders(status, body.length);
        x.getResponseBody().write(body);
    }
}
