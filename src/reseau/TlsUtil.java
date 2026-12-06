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
 * Construit les sockets TLS du client et du serveur.
 *
 * Le serveur utilise son keystore PKCS#12. Le client valide la chaîne de
 * confiance à l'aide du truststore et vérifie que le nom d'hôte correspond
 * au certificat.
 */
public final class TlsUtil {

    private static final String[] PROTOCOLES = {"TLSv1.3", "TLSv1.2"};

    private TlsUtil() {}

    /** Retourne le chemin du keystore configuré pour le serveur. */
    public static Path cheminKeystore() {
        return Path.of(System.getProperty("coffre.keystore", "serveur.p12"));
    }

    /** Retourne le chemin du truststore configuré pour le client. */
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

    /**
     * Crée une socket serveur TLS.
     *
     * @param port port d'écoute
     * @param adr adresse locale, ou null pour toutes les interfaces
     * @return socket serveur prête à accepter des connexions
     * @throws IOException si le keystore est absent ou illisible
     * @throws GeneralSecurityException si le keystore ou la configuration TLS est invalide
     */
    public static SSLServerSocket serveur(int port, InetAddress adr) throws IOException, GeneralSecurityException {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(charger(cheminKeystore()), motDePasseMagasin());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port, 50, adr);
        ss.setEnabledProtocols(PROTOCOLES);
        return ss;
    }

    /**
     * Établit une connexion TLS et vérifie le certificat du serveur.
     *
     * @param hote nom d'hôte ou adresse du serveur
     * @param port port du serveur
     * @return socket TLS après établissement de la connexion sécurisée
     * @throws IOException si la connexion ou la négociation TLS échoue
     * @throws GeneralSecurityException si le truststore ou la configuration TLS est invalide
     */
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
