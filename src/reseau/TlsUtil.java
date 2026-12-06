package reseau;

import javax.net.ssl.*;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

/**
 * TLS : le serveur présente un certificat (serveur.p12), le client le vérifie avec son
 * truststore (truststore.p12) ET vérifie que l'adresse correspond au certificat.
 * Mot de passe des magasins : variable d'environnement COFFRE_KS_PASS (défaut de dev : "changeit").
 */
public final class TlsUtil {

    private static final String[] PROTOCOLES = {"TLSv1.3", "TLSv1.2"};

    private TlsUtil() {}

    public static Path cheminKeystore() {
        return Path.of(System.getProperty("coffre.keystore", "serveur.p12"));
    }

    public static Path cheminTruststore() {
        return Path.of(System.getProperty("coffre.truststore", "truststore.p12"));
    }

    private static char[] motDePasseMagasin() {
        String p = System.getenv("COFFRE_KS_PASS");
        if (p == null) p = System.getProperty("coffre.ks.pass", "changeit");
        return p.toCharArray();
    }

    private static KeyStore charger(Path p) throws IOException, GeneralSecurityException {
        if (!Files.exists(p)) {
            throw new FileNotFoundException("Fichier de certificat introuvable : " + p.toAbsolutePath()
                    + " (générez-le avec keytool, voir les instructions)");
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(p)) {
            ks.load(in, motDePasseMagasin());
        }
        return ks;
    }

    public static SSLServerSocket serveur(int port, InetAddress adr) throws IOException, GeneralSecurityException {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(charger(cheminKeystore()), motDePasseMagasin());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port, 50, adr);
        ss.setEnabledProtocols(PROTOCOLES);
        return ss;
    }

    public static SSLSocket client(String hote, int port) throws IOException, GeneralSecurityException {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(charger(cheminTruststore()));
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);

        Socket brut = new Socket();
        brut.connect(new InetSocketAddress(hote, port), 5000);
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(brut, hote, port, true);
        s.setEnabledProtocols(PROTOCOLES);
        SSLParameters params = s.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS"); // vérifie que l'adresse figure dans le certificat
        s.setSSLParameters(params);
        s.startHandshake();
        return s;
    }
}
