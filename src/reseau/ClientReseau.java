package reseau;

import auth.MotDePasse;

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
 * Client du protocole réseau sécurisé.
 *
 * Une connexion TLS persistante représente une session. Le mot de passe
 * reste côté client et sert à dériver les secrets d'authentification et de
 * chiffrement.
 */
public class ClientReseau implements AutoCloseable {

    /** Métadonnées d'un fichier chiffré présent sur le serveur. */
    public record FichierDistant(String nom, String id, long taille) {}
    
    public record Quota(long utilise, long total) {}

    private final SSLSocket socket;
    private final Trame.Lecteur in;
    private final OutputStream out;

    private String login;
    private char[] motDePasse;
    private SecretKey cleNoms;

    /**
     * Ouvre une connexion TLS au serveur.
     *
     * @param ip nom d'hôte ou adresse du serveur
     * @param port port du serveur
     * @throws IOException si la connexion ou l'établissement TLS échoue
     */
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

    /**
     * Crée un compte sur le serveur.
     *
     * @param login identifiant souhaité
     * @param mdp mot de passe utilisateur, utilisé localement pour dériver le secret
     * @throws IOException si les données sont invalides ou si le serveur refuse la création
     * @throws GeneralSecurityException si la dérivation cryptographique échoue
     */
    public synchronized void inscrire(String login, char[] mdp) throws IOException, GeneralSecurityException {
        if (!MotDePasse.loginValide(login)) {
            throw new IOException("Identifiant invalide (3 à 32 caractères : minuscules, chiffres, - et _).");
        }
        if (!MotDePasse.mdpFort(mdp)) {
            throw new IOException("Mot de passe trop faible : 8 caractères minimum, avec majuscule, minuscule, chiffre et caractère spécial.");
        }
        Trame.ecrire(out, "INSCRIRE");
        Trame.ecrire(out, login);
        Trame.ecrire(out, MotDePasse.deriverSecretAuth(mdp, login));
        exigerOk(lireStatut());
    }

    /**
     * Authentifie la connexion et conserve les éléments requis pour la session.
     *
     * @param login identifiant du compte
     * @param mdp mot de passe utilisateur
     * @throws IOException si l'authentification échoue ou si la connexion est interrompue
     * @throws GeneralSecurityException si la dérivation cryptographique échoue
     */
    public synchronized void authentifier(String login, char[] mdp) throws IOException, GeneralSecurityException {
        if (!MotDePasse.loginValide(login) || mdp == null || mdp.length == 0) {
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

    /**
     * Change le mot de passe du compte authentifié.
     *
     * @param nouveauMdp nouveau mot de passe utilisateur
     * @throws IOException si aucune session n'est ouverte ou si le serveur refuse la modification
     * @throws GeneralSecurityException si la dérivation cryptographique échoue
     */
    public synchronized void changerMotDePasse(char[] nouveauMdp) throws IOException, GeneralSecurityException {
        exigerSession();
        if (!MotDePasse.mdpFort(nouveauMdp)) {
            throw new IOException("Mot de passe trop faible : 8 caractères minimum, avec majuscule, minuscule, chiffre et caractère spécial.");
        }
        String secretAuth = MotDePasse.deriverSecretAuth(nouveauMdp, login);
        SecretKey nouvelleCleNoms = CryptoCoffre.cleNoms(nouveauMdp, login);
        char[] nouveauMdpCopie = nouveauMdp.clone();

        try {
            Trame.ecrire(out, "CHANGER_MDP");
            Trame.ecrire(out, secretAuth);
            exigerOk(lireStatut());
        } catch (IOException e) {
            Arrays.fill(nouveauMdpCopie, '\0');
            throw e;
        }

        Arrays.fill(motDePasse, '\0');
        motDePasse = nouveauMdpCopie;
        cleNoms = nouvelleCleNoms;
    }

    /**
     * Chiffre le contenu et le nom du fichier, puis les envoie au serveur.
     *
     * @param fichier chemin du fichier local
     * @return identifiant attribué au fichier par le serveur
     * @throws IOException si la session, la lecture ou l'envoi échoue
     * @throws GeneralSecurityException si le chiffrement échoue
     */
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

    /**
     * Récupère les métadonnées des fichiers du compte courant.
     *
     * @return liste des fichiers distants
     * @throws IOException si la session ou la réponse du serveur est invalide
     */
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

    /**
     * Télécharge et déchiffre un fichier.
     *
     * @param id identifiant de stockage du fichier
     * @return contenu en clair
     * @throws IOException si la lecture réseau échoue
     * @throws GeneralSecurityException si le déchiffrement échoue, notamment si
     *         le fichier a été altéré ou si le mot de passe est incorrect
     */
    public synchronized byte[] lire(String id) throws IOException, GeneralSecurityException {
        exigerSession();
        Trame.ecrire(out, "LIRE");
        Trame.ecrire(out, id);
        exigerOk(lireStatut());
        byte[] b64 = in.lireOctets(Trame.MAX_DONNEES);
        if (b64 == null) throw new IOException("Aucun contenu reçu.");
        return CryptoCoffre.dechiffrer(Base64.getDecoder().decode(b64), motDePasse);
    }
    
    public synchronized Quota quota() throws IOException {
        exigerSession();
        Trame.ecrire(out, "QUOTA");
        String s = lireStatut();
        exigerOk(s);
        String[] p = s.split(";");
        if (p.length != 2) throw new IOException("Réponse invalide du serveur");
        return new Quota(Long.parseLong(p[0]), Long.parseLong(p[1]));
    }

    /**
     * Supprime un fichier du compte courant.
     *
     * @param id identifiant de stockage du fichier
     * @throws IOException si la session ou la suppression échoue
     */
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

    /** Ferme la connexion et efface les secrets conservés en mémoire. */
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
