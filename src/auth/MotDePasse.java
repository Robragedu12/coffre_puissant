package auth;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Dérive et vérifie les secrets utilisés pour les comptes.
 *
 * Le client transforme le mot de passe en secret d'authentification. Le serveur
 * ne reçoit et ne stocke que ce secret sous forme hachée.
 */
public final class MotDePasse {

    // Minuscules uniquement : évite que "Bob" et "bob" partagent le même dossier sous Windows
    private static final Pattern LOGIN = Pattern.compile("^[a-z0-9_-]{3,32}$");
    private static final Pattern RESERVES = Pattern.compile("^(con|prn|aux|nul|com[1-9]|lpt[1-9])$");
    private static final Pattern MDP_FORT =
            Pattern.compile("^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=!])(?=\\S+$).{8,}$");
    // 32 octets encodés en Base64 = 43 caractères + "="
    private static final Pattern SECRET_AUTH = Pattern.compile("^[A-Za-z0-9+/]{43}=$");

    // Un nombre élevé de calculs rend les essais de mots de passe plus lents.
    private static final int ITER_CLIENT = 600_000;
    private static final int ITER_STOCKAGE = 100_000;
    private static final int TAILLE_SEL = 16;
    private static final int TAILLE_CLE_BITS = 256;
    private static final SecureRandom RNG = new SecureRandom();

    private MotDePasse() {}

    /** Vérifie le format et les noms réservés par Windows. */
    public static boolean loginValide(String login) {
        return login != null && LOGIN.matcher(login).matches() && !RESERVES.matcher(login).matches();
    }

    /** Vérifie les exigences de robustesse du mot de passe utilisateur. */
    public static boolean mdpFort(char[] mdp) {
        return mdp != null && MDP_FORT.matcher(CharBuffer.wrap(mdp)).matches();
    }

    /** Vérifie que le secret d'authentification possède le format Base64 attendu. */
    public static boolean secretAuthValide(String secret) {
        return secret != null && SECRET_AUTH.matcher(secret).matches();
    }

    /**
     * Crée le secret que le client envoie pour s'authentifier.
     *
     * Le même mot de passe et le même identifiant produisent toujours le même
     * secret. Le mot de passe lui-même n'est pas envoyé au serveur.
     *
     * @param mdp mot de passe utilisateur
     * @param login identifiant auquel le secret est associé
     * @return secret encodé en Base64
     * @throws GeneralSecurityException si l'algorithme de dérivation est indisponible
     */
    public static String deriverSecretAuth(char[] mdp, String login) throws GeneralSecurityException {
        byte[] sel = ("coffre-auth:" + login).getBytes(StandardCharsets.UTF_8);
        byte[] secret = pbkdf2(mdp, sel, ITER_CLIENT);
        return Base64.getEncoder().encodeToString(secret);
    }

    /**
     * Hache un secret avec un sel aléatoire avant de l'enregistrer sur le serveur.
     *
     * Le sel aléatoire évite que deux comptes ayant le même secret aient le même
     * hachage stocké.
     *
     * @param secret secret d'authentification à hacher
     * @return valeur au format iterations:sel:hash
     * @throws GeneralSecurityException si l'algorithme de dérivation est indisponible
     */
    public static String hasher(char[] secret) throws GeneralSecurityException {
        byte[] sel = new byte[TAILLE_SEL];
        RNG.nextBytes(sel);
        byte[] hachage = pbkdf2(secret, sel, ITER_STOCKAGE);

        return ITER_STOCKAGE + ":"
                + Base64.getEncoder().encodeToString(sel) + ":"
                + Base64.getEncoder().encodeToString(hachage);
    }

    /**
     * Vérifie un secret en le recalculant avec le sel et le nombre de calculs enregistrés.
     *
     * @param secret secret à vérifier
     * @param stocke valeur hachée au format produit par la méthode hasher
     * @return true si le secret correspond à la valeur enregistrée
     */
    public static boolean verifier(char[] secret, String stocke) {
        if (secret == null || stocke == null) {
            return false;
        }

        String[] parties = stocke.split(":", -1);
        if (parties.length != 3) {
            return false;
        }

        try {
            int iterations = Integer.parseInt(parties[0]);
            if (iterations < 1_000 || iterations > 10_000_000) {
                return false;
            }

            byte[] sel = Base64.getDecoder().decode(parties[1]);
            byte[] hachageEnregistre = Base64.getDecoder().decode(parties[2]);
            byte[] hachageCalcule = pbkdf2(secret, sel, iterations);

            // Cette comparaison ne révèle pas où les deux valeurs diffèrent.
            return MessageDigest.isEqual(hachageEnregistre, hachageCalcule);
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Effectue une dérivation factice afin de limiter les indices temporels
     * lorsqu'un identifiant n'existe pas.
     *
     * @param secret secret fourni lors de la tentative d'authentification
     */
    public static void verifierFactice(char[] secret) {
        try {
            pbkdf2(secret, new byte[TAILLE_SEL], ITER_STOCKAGE);
        } catch (GeneralSecurityException ignore) {
        }
    }

    /**
     * Applique PBKDF2 avec SHA-256 pour produire une clé de 256 bits.
     * PBKDF2 est une méthode qui transforme un mot de passe en une valeur dérivée,
     * en répétant un calcul cryptographique un grand nombre de fois
     */
    private static byte[] pbkdf2(char[] secret, byte[] sel, int iterations) throws GeneralSecurityException {
        PBEKeySpec specification = new PBEKeySpec(secret, sel, iterations, TAILLE_CLE_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(specification).getEncoded();
        } finally {
            specification.clearPassword();
        }
    }
}
