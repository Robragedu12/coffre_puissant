package reseau;

import auth.MotDePasse;
import auth.Validation;

import javax.crypto.SecretKey;
import javax.net.ssl.SSLSocket;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Client réseau : une connexion TLS persistante = une session.
 * Le mot de passe sert uniquement localement (secret d'authentification + clés AES) et n'est jamais envoyé.
 */
public class ClientReseau implements AutoCloseable {

    public record FichierDistant(String nom, String id, long taille) {}

    private final SSLSocket socket;
    private final Trame.Lecteur in;
    private final OutputStream out;

    private String login;
    private char[] motDePasse;
    private SecretKey cleNoms;

    public ClientReseau(String ip, int port) throws IOException {
        try {
            socket = TlsUtil.client(ip, port);
        } catch (GeneralSecurityException e) {
            throw new IOException("Connexion sécurisée impossible : " + e.getMessage(), e);
        }
        socket.setSoTimeout(5 * 60 * 1000);
        in = new Trame.Lecteur(socket.getInputStream());
        out = new BufferedOutputStream(socket.getOutputStream(), 65536);
    }

    public synchronized void inscrire(String login, char[] mdp) throws IOException, GeneralSecurityException {
        if (!Validation.loginValide(login)) {
            throw new IOException("Identifiant invalide (3 à 32 caractères : minuscules, chiffres, - et _).");
        }
        if (!Validation.mdpFort(mdp)) {
            throw new IOException("Mot de passe trop faible : 8 caractères minimum, avec majuscule, minuscule, chiffre et caractère spécial.");
        }
        Trame.ecrire(out, "INSCRIRE");
        Trame.ecrire(out, login);
        Trame.ecrire(out, MotDePasse.deriverSecretAuth(mdp, login));
        exigerOk(lireStatut());
    }

    public synchronized void authentifier(String login, char[] mdp) throws IOException, GeneralSecurityException {
        if (!Validation.loginValide(login) || mdp == null || mdp.length == 0) {
            throw new IOException("Identifiant ou mot de passe incorrect");
        }
        Trame.ecrire(out, "AUTH");
        Trame.ecrire(out, login);
        Trame.ecrire(out, MotDePasse.deriverSecretAuth(mdp, login));
        exigerOk(lireStatut());

        this.login = login;
        this.motDePasse = mdp.clone();
        this.cleNoms = CryptoCoffre.cleNoms(mdp, login);
    }

    public String getLogin() {
        return login;
    }

    /** Chiffre le fichier et son nom, puis l'envoie. @return l'identifiant de stockage */
    public synchronized String envoyer(Path fichier) throws IOException, GeneralSecurityException {
        exigerSession();
        if (Files.size(fichier) > Trame.TAILLE_MAX_FICHIER) {
            throw new IOException("Le fichier dépasse la limite autorisée de 50 Mo.");
        }
        byte[] blob = CryptoCoffre.chiffrer(Files.readAllBytes(fichier), motDePasse);
        byte[] nom = CryptoCoffre.chiffrerAvecCle(fichier.getFileName().toString().getBytes(StandardCharsets.UTF_8), cleNoms);

        Trame.ecrire(out, "ENVOYER");
        Trame.ecrire(out, Base64.getEncoder().encodeToString(nom));
        Trame.ecrireBase64(out, blob);

        String rep = lireStatut();
        exigerOk(rep.startsWith("ERREUR") ? rep : "OK");
        return rep;
    }

    public synchronized List<FichierDistant> lister() throws IOException {
        exigerSession();
        Trame.ecrire(out, "LIST");
        String n = lireStatut();
        if (n.startsWith("ERREUR")) throw new IOException(n);
        int nb;
        try {
            nb = Integer.parseInt(n);
        } catch (NumberFormatException e) {
            throw new IOException("Réponse invalide du serveur");
        }
        if (nb < 0 || nb > 100_000) throw new IOException("Réponse invalide du serveur");

        List<FichierDistant> liste = new ArrayList<>();
        for (int i = 0; i < nb; i++) {
            String[] p = in.lireLigne(Trame.MAX_NOM + 200).split(";");
            if (p.length != 3) continue;
            String nom;
            try {
                nom = new String(CryptoCoffre.dechiffrerAvecCle(Base64.getDecoder().decode(p[0]), cleNoms), StandardCharsets.UTF_8);
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                nom = "<nom illisible>";
            }
            liste.add(new FichierDistant(nom, p[1], Long.parseLong(p[2])));
        }
        return liste;
    }

    /** @throws javax.crypto.AEADBadTagException si le fichier a été altéré ou si le mot de passe est faux */
    public synchronized byte[] lire(String id) throws IOException, GeneralSecurityException {
        exigerSession();
        Trame.ecrire(out, "LIRE");
        Trame.ecrire(out, id);
        exigerOk(lireStatut());
        byte[] b64 = in.lireOctets(Trame.MAX_DONNEES);
        if (b64 == null) throw new IOException("Aucun contenu reçu.");
        return CryptoCoffre.dechiffrer(Base64.getDecoder().decode(b64), motDePasse);
    }

    public synchronized void supprimer(String id) throws IOException {
        exigerSession();
        Trame.ecrire(out, "SUPPRIMER");
        Trame.ecrire(out, id);
        exigerOk(lireStatut());
    }

    private String lireStatut() throws IOException {
        String s = in.lireLigne(Trame.MAX_STATUT);
        if (s == null) throw new IOException("Connexion fermée par le serveur.");
        return s;
    }

    private static void exigerOk(String statut) throws IOException {
        if (statut.startsWith("ERREUR")) throw new IOException(statut.replaceFirst("^ERREUR : ?", ""));
    }

    private void exigerSession() {
        if (login == null) throw new IllegalStateException("Aucune session ouverte.");
    }

    @Override
    public synchronized void close() {
        try {
            Trame.ecrire(out, "QUITTER");
        } catch (IOException ignore) {
        }
        try {
            socket.close();
        } catch (IOException ignore) {
        }
        if (motDePasse != null) Arrays.fill(motDePasse, '\0');
        motDePasse = null;
        cleNoms = null;
        login = null;
    }
}
