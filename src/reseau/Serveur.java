package reseau;

import auth.SignIn;
import auth.Validation;

import javax.net.ssl.SSLServerSocket;
import javax.security.auth.callback.*;
import javax.security.auth.login.LoginContext;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Serveur TLS. Une session = une connexion authentifiée :
 *  - seules les commandes INSCRIRE et AUTH sont acceptées sans session ;
 *  - l'identité de l'utilisateur est celle de la connexion, jamais celle envoyée par le client.
 */
public class Serveur {

    private static final int MAX_CLIENTS = 8;
    private static final int DELAI_AVANT_AUTH_MS = 30_000;
    private static final int DELAI_SESSION_MS = 30 * 60 * 1000;
    private static final int MAX_ECHECS_AUTH = 5;

    public static String ipServeur() {
        try {
            String ip = AdresseServeurAuto.getIPv4("Intel");
            return ip != null ? ip : "127.0.0.1";
        } catch (SocketException e) {
            return "127.0.0.1";
        }
    }

    private static final CountDownLatch PRET = new CountDownLatch(1);
    private static volatile String erreurDemarrage;

    /**
     * Attend que le serveur ait démarré (ou échoué).
     * @return null si tout va bien, sinon la cause de l'échec du démarrage.
     */
    public static String attendreDemarrage(long delaiMs) {
        try {
            PRET.await(delaiMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return erreurDemarrage;
    }

    /** Démarre sur TOUTES les interfaces (accessible en 127.0.0.1 et depuis le réseau local). */
    public static void lancerServeur(int port) {
        lancerServeur(port, null);
    }

    /** @param ip adresse d'écoute, ou null pour toutes les interfaces */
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
            System.out.println("[Serveur] Démarré (TLS) sur " + (ip == null ? "toutes les interfaces" : ip) + ":" + port);
            PRET.countDown();
            while (!s.isClosed()) {
                Socket c = s.accept();
                pool.execute(() -> traiterClient(c));
            }
        } catch (Exception e) {
            if (e instanceof BindException) {
                erreurDemarrage = "Le port " + port + " est déjà utilisé : une ancienne exécution tourne encore. "
                        + "Arrêtez-la (carré rouge de la console Eclipse) puis relancez.";
            } else {
                erreurDemarrage = e.getMessage() != null ? e.getMessage() : e.toString();
            }
            System.err.println("[Serveur] Arrêt : " + erreurDemarrage);
            PRET.countDown();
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
                        boolean ok = new SignIn().creerUtilisateur(l, secret);
                        Trame.ecrire(out, ok ? "OK" : "ERREUR : identifiant invalide ou déjà utilisé");

                    } else if (cmd.equals("AUTH")) {
                        String l = in.lireLigne(Trame.MAX_LOGIN);
                        String secret = in.lireLigne(Trame.MAX_SECRET);
                        if (l == null || secret == null) return;
                        if (login != null) {
                            Trame.ecrire(out, "ERREUR : session déjà ouverte");
                        } else if (Validation.loginValide(l) && Validation.secretAuthValide(secret) && authentifier(l, secret)) {
                            login = l;
                            c.setSoTimeout(DELAI_SESSION_MS);
                            System.out.println("[Serveur] Session ouverte pour '" + login + "'");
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

                    } else {
                        traiterCommande(cmd, login, in, out);
                    }
                } catch (Trame.TrameTropGrandeException e) {
                    Trame.ecrire(out, "ERREUR : trame trop volumineuse");
                    return; // impossible de resynchroniser le flux
                }
            }
        } catch (Exception e) {
            System.out.println("[Serveur] Fin de communication : " + e.getMessage());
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
                        System.out.println("[Serveur] Fichier chiffré stocké pour '" + login + "' -> " + id);
                        Trame.ecrire(out, id);
                    }
                }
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
            System.err.println("[Serveur] Erreur JAAS (jaas.config ?) : " + e);
            return false;
        } finally {
            java.util.Arrays.fill(s, '\0');
        }
    }
}
