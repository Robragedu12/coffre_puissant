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
 * Chiffre et déchiffre le contenu ainsi que les noms des fichiers.
 *
 * Les données utilisent AES-256. La clé du contenu est dérivée du mot
 * de passe avec un sel aléatoire par fichier. Les noms utilisent une clé
 * dérivée séparément pour chaque compte. Aucune clé n'est enregistrée.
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

    /**
     * Chiffre le contenu avec un sel et un vecteur d'initialisation aléatoires.
     *
     * @param clair contenu en clair
     * @param mdp mot de passe utilisé pour dériver la clé
     * @return données chiffrées préfixées du sel et du vecteur d'initialisation
     * @throws GeneralSecurityException si le chiffrement ou la dérivation échoue
     */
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

    /**
     * Déchiffre le contenu et vérifie son intégrité.
     *
     * @param blob contenu chiffré au format produit par la méthode chiffrer
     * @param mdp mot de passe utilisé pour dériver la clé
     * @return contenu en clair
     * @throws GeneralSecurityException si le format, le mot de passe ou l'intégrité est invalide
     */
    public static byte[] dechiffrer(byte[] blob, char[] mdp) throws GeneralSecurityException {
        if (blob.length < SURCOUT) throw new GeneralSecurityException("Données invalides");
        byte[] salt = Arrays.copyOfRange(blob, 0, SALT_LEN);
        byte[] iv = Arrays.copyOfRange(blob, SALT_LEN, SALT_LEN + IV_LEN);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, deriveKey(mdp, salt), new GCMParameterSpec(TAG_BITS, iv));
        return c.doFinal(blob, SALT_LEN + IV_LEN, blob.length - SALT_LEN - IV_LEN);
    }

    /**
     * Dérive la clé dédiée au chiffrement des noms de fichiers d'un compte.
     *
     * @param mdp mot de passe utilisateur
     * @param login identifiant du compte
     * @return clé AES du compte
     * @throws GeneralSecurityException si la dérivation échoue
     */
    public static SecretKey cleNoms(char[] mdp, String login) throws GeneralSecurityException {
        return deriveKey(mdp, ("coffre-noms:" + login).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Chiffre des données avec une clé existante et un vecteur aléatoire.
     *
     * @param clair données en clair
     * @param cle clé AES
     * @return vecteur d'initialisation suivi des données chiffrées et du tag
     * @throws GeneralSecurityException si le chiffrement échoue
     */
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

    /**
     * Déchiffre des données protégées avec une clé existante.
     *
     * @param blob données chiffrées au format produit par la méthode chiffrerAvecCle
     * @param cle clé AES
     * @return données en clair
     * @throws GeneralSecurityException si le format ou l'intégrité est invalide
     */
    public static byte[] dechiffrerAvecCle(byte[] blob, SecretKey cle) throws GeneralSecurityException {
        if (blob.length < IV_LEN + TAG_BITS / 8) throw new GeneralSecurityException("Données invalides");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, cle, new GCMParameterSpec(TAG_BITS, blob, 0, IV_LEN));
        return c.doFinal(blob, IV_LEN, blob.length - IV_LEN);
    }
}
