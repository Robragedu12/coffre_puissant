package reseau;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Chiffre/déchiffre avec une clé AES-256 dérivée du mot de passe. Aucune clé n'est stockée.
 *  - Contenu des fichiers : clé dérivée avec un sel aléatoire par fichier.
 *    Format du blob : [sel 16][iv 12][chiffré + tag GCM 16]
 *  - Noms de fichiers : une clé par session (sel "coffre-noms:login"), calculée une seule fois.
 *    Format : [iv 12][chiffré + tag GCM 16]
 */
public class CryptoCoffre {

    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private static final int ITERATIONS = 600_000;
    public static final int SURCOUT = SALT_LEN + IV_LEN + TAG_BITS / 8; // 44 octets

    private static final SecureRandom RNG = new SecureRandom();

    static SecretKey deriveKey(char[] mdp, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(mdp, salt, ITERATIONS, 256);
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return new SecretKeySpec(f.generateSecret(spec).getEncoded(), "AES");
        } finally {
            spec.clearPassword();
        }
    }

    public static byte[] chiffrer(byte[] clair, char[] mdp) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        RNG.nextBytes(salt);
        RNG.nextBytes(iv);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, deriveKey(mdp, salt), new GCMParameterSpec(TAG_BITS, iv));
        byte[] chiffre = c.doFinal(clair);

        byte[] blob = new byte[SALT_LEN + IV_LEN + chiffre.length];
        System.arraycopy(salt, 0, blob, 0, SALT_LEN);
        System.arraycopy(iv, 0, blob, SALT_LEN, IV_LEN);
        System.arraycopy(chiffre, 0, blob, SALT_LEN + IV_LEN, chiffre.length);
        return blob;
    }

    /** Lève AEADBadTagException si mauvais mot de passe ou données modifiées. */
    public static byte[] dechiffrer(byte[] blob, char[] mdp) throws GeneralSecurityException {
        if (blob.length < SURCOUT) throw new GeneralSecurityException("Données invalides");
        byte[] salt = Arrays.copyOfRange(blob, 0, SALT_LEN);
        byte[] iv = Arrays.copyOfRange(blob, SALT_LEN, SALT_LEN + IV_LEN);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, deriveKey(mdp, salt), new GCMParameterSpec(TAG_BITS, iv));
        return c.doFinal(blob, SALT_LEN + IV_LEN, blob.length - SALT_LEN - IV_LEN);
    }

    /** Clé servant à chiffrer les noms de fichiers (dérivée une fois par session). */
    public static SecretKey cleNoms(char[] mdp, String login) throws GeneralSecurityException {
        return deriveKey(mdp, ("coffre-noms:" + login).getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] chiffrerAvecCle(byte[] clair, SecretKey cle) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LEN];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, cle, new GCMParameterSpec(TAG_BITS, iv));
        byte[] chiffre = c.doFinal(clair);
        byte[] blob = new byte[IV_LEN + chiffre.length];
        System.arraycopy(iv, 0, blob, 0, IV_LEN);
        System.arraycopy(chiffre, 0, blob, IV_LEN, chiffre.length);
        return blob;
    }

    public static byte[] dechiffrerAvecCle(byte[] blob, SecretKey cle) throws GeneralSecurityException {
        if (blob.length < IV_LEN + TAG_BITS / 8) throw new GeneralSecurityException("Données invalides");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, cle, new GCMParameterSpec(TAG_BITS, blob, 0, IV_LEN));
        return c.doFinal(blob, IV_LEN, blob.length - IV_LEN);
    }
}
