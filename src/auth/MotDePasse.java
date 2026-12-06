package auth;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Gestion des mots de passe.
 *
 * Le vrai mot de passe de l'utilisateur ne quitte JAMAIS le client. Le client en dérive un
 * "secret d'authentification" (PBKDF2, sel propre à l'usage) qu'il envoie au serveur.
 * Le serveur ne stocke qu'un hachage PBKDF2 (sel aléatoire) de ce secret.
 * La clé de chiffrement des fichiers est dérivée avec d'autres sels : le serveur ne peut pas la calculer.
 */
public final class MotDePasse {

    private static final int ITER_CLIENT = 600_000;
    private static final int ITER_STOCKAGE = 100_000;
    private static final SecureRandom RNG = new SecureRandom();

    private MotDePasse() {}

    /** Côté client : secret envoyé au serveur pour s'authentifier. */
    public static String deriverSecretAuth(char[] mdp, String login) throws GeneralSecurityException {
        byte[] sel = ("coffre-auth:" + login).getBytes(StandardCharsets.UTF_8);
        return Base64.getEncoder().encodeToString(pbkdf2(mdp, sel, ITER_CLIENT));
    }

    /** Côté serveur : valeur stockée dans users.json, au format "iterations:sel:hash". */
    public static String hasher(char[] secret) throws GeneralSecurityException {
        byte[] sel = new byte[16];
        RNG.nextBytes(sel);
        byte[] h = pbkdf2(secret, sel, ITER_STOCKAGE);
        return ITER_STOCKAGE + ":" + Base64.getEncoder().encodeToString(sel) + ":" + Base64.getEncoder().encodeToString(h);
    }

    /** Comparaison en temps constant. */
    public static boolean verifier(char[] secret, String stocke) {
        try {
            String[] p = stocke.split(":");
            if (p.length != 3) return false;
            int iter = Integer.parseInt(p[0]);
            if (iter < 1000 || iter > 10_000_000) return false;
            byte[] sel = Base64.getDecoder().decode(p[1]);
            byte[] attendu = Base64.getDecoder().decode(p[2]);
            return MessageDigest.isEqual(pbkdf2(secret, sel, iter), attendu);
        } catch (Exception e) {
            return false;
        }
    }

    /** Pour un identifiant inconnu : même durée de calcul, afin de ne pas révéler quels comptes existent. */
    public static void verifierFactice(char[] secret) {
        try {
            pbkdf2(secret, new byte[16], ITER_STOCKAGE);
        } catch (GeneralSecurityException ignore) {
        }
    }

    private static byte[] pbkdf2(char[] mdp, byte[] sel, int iter) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(mdp, sel, iter, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }
}
