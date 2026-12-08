package reseau;

import auth.SignIn;
import auth.MotDePasse;

import javax.net.ssl.SSLServerSocket;
import javax.security.auth.callback.*;
import javax.security.auth.login.LoginContext;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.BindException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Serveur TLS de l'application.
 *
 * Chaque connexion authentifiée constitue une session. Avant authentification,
 * seules la création de compte et l'authentification sont accessibles ; l'identité
 * utilisée ensuite provient de la session.
 */
public class Serveur {

    private static final Path FICHIER_JOURNAL = Path.of("serveur.log");
    private static final DateTimeFormatter FORMAT_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final int MAX_CLIENTS = 8;
    private static final int DELAI_AVANT_AUTH_MS = 30_000;
    private static final int DELAI_SESSION_MS = 30 * 60 * 1000;
    private static final int MAX_ECHECS_AUTH = 5;

    /**
     * Cherche la première adresse IPv4 d'une interface dont le nom contient
     * le texte fourni.
     *
     * @param partialName texte à rechercher dans le nom de l'interface
     * @return adresse IPv4, ou null si aucune interface ne correspond
     * @throws SocketException si le système ne peut pas énumérer les interfaces
     */
    public static String getIPv4(String partialName) throws SocketException {
        Enumeration<NetworkInterface> nets = NetworkInterface.getNetworkInterfaces();
        for (NetworkInterface netint : Collections.list(nets)) {
            if (netint.getDisplayName().contains(partialName)) {
                for (InetAddress inetAddress : Collections.list(netint.getInetAddresses())) {
                    if (inetAddress instanceof Inet4Address) {
                        return inetAddress.getHostAddress();
                    }
                }
            }
        }
        return null;
    }

    private static synchronized void journaliser(String message) {
        String ligne = LocalDateTime.now().format(FORMAT_DATE) + " - " + message + System.lineSeparator();
        try {
            Files.writeString(FICHIER_JOURNAL, ligne, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            throw new UncheckedIOException("Impossible d'écrire dans " + FICHIER_JOURNAL.toAbsolutePath(), e);
        }
    }

    /**
     * Point d'entrée du serveur.
     */
    public static void main(String[] args) {
        int port = 12345;
        String ip = null;

        for (int i = 0; i < args.length; i++) {
            if ("--port".equals(args[i]) && i + 1 < args.length) {
                port = Integer.parseInt(args[++i]);
            } else if ("--ip".equals(args[i]) && i + 1 < args.length) {
                ip = args[++i];
            } else if ("--aide".equals(args[i]) || "-h".equals(args[i])) {
                System.out.println("Usage : java -jar coffre-serveur.jar [--port 12345] [--ip ADRESSE]");
                System.out.println("Sans --ip, le serveur ecoute sur toutes les interfaces.");
                return;
            }
        }

        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port invalide : " + port);
        }
        lancerServeur(port, ip);
    }

    /**
     * Démarre le serveur sur une adresse précise ou sur toutes les interfaces.
     *
     * @param port port d'écoute
     * @param ip adresse d'écoute, ou null pour toutes les interfaces
     */
    public static void lancerServeur(int port, String ip) {
        if (System.getProperty("java.security.auth.login.config") == null) {
            System.setProperty("java.security.auth.login.config", "jaas.config");
        }
        ExecutorService pool = Executors.newFixedThreadPool(MAX_CLIENTS, r -> {
            Thread t = new Thread(r, "client-coffre");
            t.setDaemon(true);
            return t;
        });
        try (SSLServerSocket s = TlsUtil.serveur(port, ip == null ? null : InetAddress.getByName(ip))) {
            journaliser("[Serveur] Démarré (TLS) sur " + (ip == null ? "toutes les interfaces" : ip) + ":" + port);
            while (!s.isClosed()) {
                Socket c = s.accept();
                pool.execute(() -> traiterClient(c));
            }
        } catch (Exception e) {
            String erreurDemarrage;
            if (e instanceof BindException) {
                erreurDemarrage = "Le port " + port + " est déjà utilisé : une ancienne exécution tourne encore. "
                        + "Arrêtez-la (carré rouge de la console Eclipse) puis relancez.";
            } else {
                erreurDemarrage = e.getMessage() != null ? e.getMessage() : e.toString();
            }
            journaliser("[Serveur] Arrêt : " + erreurDemarrage);
        }
    }

    private static void traiterClient(Socket c) {
        try (c) {
            c.setSoTimeout(DELAI_AVANT_AUTH_MS);
            Trame.Lecteur in = new Trame.Lecteur(c.getInputStream());
            OutputStream out = new BufferedOutputStream(c.getOutputStream(), 65536);
            String login = null;
            int echecs = 0;

            while (true) {
                String cmd;
                try {
                    cmd = in.lireLigne(Trame.MAX_CMD);
                } catch (Trame.TrameTropGrandeException e) {
                    Trame.ecrire(out, "ERREUR : trame trop volumineuse");
                    return;
                }
                if (cmd == null) return;

                try {
                    if (cmd.equals("QUITTER")) {
                        Trame.ecrire(out, "BYE");
                        return;

                    } else if (cmd.equals("INSCRIRE")) {
                        String l = in.lireLigne(Trame.MAX_LOGIN);
                        String secret = in.lireLigne(Trame.MAX_SECRET);
                        if (l == null || secret == null) return;
                        boolean ok = SignIn.creerUtilisateur(l, secret);
                        Trame.ecrire(out, ok ? "OK" : "ERREUR : identifiant invalide ou déjà utilisé");

                    } else if (cmd.equals("AUTH")) {
                        String l = in.lireLigne(Trame.MAX_LOGIN);
                        String secret = in.lireLigne(Trame.MAX_SECRET);
                        if (l == null || secret == null) return;
                        if (login != null) {
                            Trame.ecrire(out, "ERREUR : session déjà ouverte");
                        } else if (MotDePasse.loginValide(l) && MotDePasse.secretAuthValide(secret) && authentifier(l, secret)) {
                            login = l;
                            c.setSoTimeout(DELAI_SESSION_MS);
                            journaliser("[Serveur] Session ouverte pour '" + login + "'");
                            Trame.ecrire(out, "OK");
                        } else {
                            Thread.sleep(400); // freine les essais
                            Trame.ecrire(out, "ERREUR : identifiant ou mot de passe incorrect");
                            if (++echecs >= MAX_ECHECS_AUTH) return;
                        }

                    } else if (login == null) {
                        // Pas de session : on refuse et on coupe (les arguments restent illisibles)
                        Trame.ecrire(out, "ERREUR : session requise");
                        return;

                    } else if (cmd.equals("CHANGER_MDP")) {
                        String secretNouveau = in.lireLigne(Trame.MAX_SECRET);
                        if (secretNouveau == null) return;
                        boolean ok = SignIn.changerMotDePasse(login, secretNouveau);
                        Trame.ecrire(out, ok ? "OK" : "ERREUR : nouveau mot de passe invalide");

                    } else {
                        traiterCommande(cmd, login, in, out);
                    }
                } catch (Trame.TrameTropGrandeException e) {
                    Trame.ecrire(out, "ERREUR : trame trop volumineuse");
                    return; // impossible de resynchroniser le flux
                }
            }
        } catch (Exception e) {
            journaliser("[Serveur] Fin de communication : " + e.getMessage());
        }
    }

    private static void traiterCommande(String cmd, String login, Trame.Lecteur in, OutputStream out) throws IOException {
        try {
            switch (cmd) {
                case "ENVOYER" -> {
                    String nom = in.lireLigne(Trame.MAX_NOM);
                    byte[] b64 = in.lireOctets(Trame.MAX_DONNEES);
                    if (nom == null || b64 == null) throw new java.io.EOFException();
                    if (!Stockage.nomValide(nom)) {
                        Trame.ecrire(out, "ERREUR : nom de fichier invalide");
                        return;
                    }
                    byte[] chiffre;
                    try {
                        chiffre = Base64.getDecoder().decode(b64);
                    } catch (IllegalArgumentException e) {
                        Trame.ecrire(out, "ERREUR : données invalides");
                        return;
                    }
                    if (chiffre.length > Trame.TAILLE_MAX_CHIFFRE) {
                        Trame.ecrire(out, "ERREUR : le fichier dépasse la limite de 50 Mo");
                    } else if (chiffre.length < CryptoCoffre.SURCOUT) {
                        Trame.ecrire(out, "ERREUR : données invalides");
                    } else {
                        String id = Stockage.sauvegarderFichier(login, nom, chiffre);
                        journaliser("[Serveur] Fichier chiffré stocké pour '" + login + "' -> " + id);
                        Trame.ecrire(out, id);
                    }
                }
                case "QUOTA" -> Trame.ecrire(out,  Stockage.octetsUtilises(login) + ";" + Stockage.quotaOctets());
                case "LIST" -> {
                    List<String> lignes = Stockage.listerFichiers(login);
                    Trame.ecrire(out, String.valueOf(lignes.size()));
                    for (String l : lignes) Trame.ecrire(out, l);
                }
                case "LIRE" -> {
                    String id = in.lireLigne(Trame.MAX_ID);
                    if (id == null) throw new java.io.EOFException();
                    byte[] donnees = Stockage.lireFichier(login, id);
                    Trame.ecrire(out, "OK");
                    Trame.ecrireBase64(out, donnees);
                }
                case "SUPPRIMER" -> {
                    String id = in.lireLigne(Trame.MAX_ID);
                    if (id == null) throw new java.io.EOFException();
                    boolean ok = Stockage.supprimerFichier(login, id);
                    Trame.ecrire(out, ok ? "OK" : "ERREUR : fichier introuvable");
                }
                default -> Trame.ecrire(out, "ERREUR : commande inconnue");
            }
        } catch (Stockage.ErreurStockage e) {
            Trame.ecrire(out, "ERREUR : " + e.getMessage());
        }
    }

    /** Authentification via JAAS (module auth.Login). */
    private static boolean authentifier(String login, String secret) {
        char[] s = secret.toCharArray();
        try {
            CallbackHandler handler = callbacks -> {
                for (Callback cb : callbacks) {
                    if (cb instanceof NameCallback nc) nc.setName(login);
                    else if (cb instanceof PasswordCallback pc) pc.setPassword(s);
                    else throw new UnsupportedCallbackException(cb);
                }
            };
            new LoginContext("MonAppAuth", handler).login();
            return true;
        } catch (javax.security.auth.login.LoginException e) {
            return false;
        } catch (Exception e) {
            journaliser("[Serveur] Erreur JAAS (jaas.config ?) : " + e);
            return false;
        } finally {
            java.util.Arrays.fill(s, '\0');
        }
    }
}
