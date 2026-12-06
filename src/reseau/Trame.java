package reseau;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * Encode et lit les trames du protocole réseau.
 *
 * Chaque valeur occupe une ligne UTF-8 ; les données binaires sont encodées
 * en Base64. Les tailles maximales limitent la mémoire consommée par une trame.
 */
public final class Trame {

    /** Taille maximale d'une commande en octets. */
    public static final int MAX_CMD = 32;
    /** Taille maximale d'un identifiant de compte en octets. */
    public static final int MAX_LOGIN = 64;
    /** Taille maximale d'un secret d'authentification en octets. */
    public static final int MAX_SECRET = 64;
    /** Taille maximale d'un identifiant de fichier en octets. */
    public static final int MAX_ID = 64;
    /** Taille maximale d'un nom chiffré encodé en Base64. */
    public static final int MAX_NOM = 2048;      // nom chiffré en Base64
    /** Taille maximale d'une réponse de statut en octets. */
    public static final int MAX_STATUT = 4096;   // réponses courtes du serveur

    /** Taille maximale d'un fichier en clair, en octets. */
    public static final long TAILLE_MAX_FICHIER = 50_000_000L; // 50 Mo en clair
    /** Taille maximale d'un fichier chiffré, en octets. */
    public static final long TAILLE_MAX_CHIFFRE = TAILLE_MAX_FICHIER + CryptoCoffre.SURCOUT;
    /** Longueur maximale, en octets, d'une ligne de données encodée en Base64. */
    public static final int MAX_DONNEES = (int) (((TAILLE_MAX_CHIFFRE + 2) / 3) * 4);

    private Trame() {}

    /**
     * Signale qu'une trame dépasse la limite autorisée.
     */
    public static class TrameTropGrandeException extends IOException {
        /**
         * Crée l'exception correspondant à la limite indiquée.
         *
         * @param max taille maximale autorisée en octets
         */
        public TrameTropGrandeException(int max) {
            super("Trame trop volumineuse (maximum " + max + " octets)");
        }
    }

    /**
     * Écrit une chaîne UTF-8 terminée par un retour à la ligne.
     *
     * @param out flux de destination
     * @param s valeur à écrire
     * @throws IOException si l'écriture échoue
     */
    public static void ecrire(OutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.UTF_8));
        out.write('\n');
        out.flush();
    }

    /**
     * Écrit des données binaires encodées en Base64 et terminées par un retour à la ligne.
     *
     * @param out flux de destination
     * @param donnees données à encoder et écrire
     * @throws IOException si l'écriture échoue
     */
    public static void ecrireBase64(OutputStream out, byte[] donnees) throws IOException {
        out.write(Base64.getEncoder().encode(donnees));
        out.write('\n');
        out.flush();
    }

    /** Lecteur de lignes bornées depuis un flux d'entrée. */
    public static final class Lecteur {
        private final InputStream in;
        private final byte[] buf = new byte[65536];
        private int pos = 0, lim = 0;

        /**
         * Crée un lecteur pour le flux fourni.
         *
         * @param in flux source
         */
        public Lecteur(InputStream in) {
            this.in = in;
        }

        /**
         * Lit une ligne sous forme d'octets, sans son terminateur.
         *
         * @param max longueur maximale autorisée
         * @return octets de la ligne, ou null si le flux est terminé
         * @throws IOException si la lecture échoue ou si la trame est incomplète
         * @throws TrameTropGrandeException si la ligne dépasse la limite
         */
        public byte[] lireOctets(int max) throws IOException {
            byte[] out = new byte[128];
            int n = 0;
            while (true) {
                if (pos == lim) {
                    lim = in.read(buf, 0, buf.length);
                    pos = 0;
                    if (lim == -1) {
                        lim = 0;
                        if (n == 0) return null;
                        throw new EOFException("Trame incomplète");
                    }
                }
                int debut = pos;
                while (pos < lim && buf[pos] != '\n') pos++;
                int len = pos - debut;
                if ((long) n + len > (long) max + 1) throw new TrameTropGrandeException(max);
                if (n + len > out.length) {
                    out = Arrays.copyOf(out, (int) Math.max(n + len, Math.min((long) max + 1, out.length * 2L)));
                }
                System.arraycopy(buf, debut, out, n, len);
                n += len;
                if (pos < lim) {
                    pos++; // consomme le '\n'
                    if (n > 0 && out[n - 1] == '\r') n--;
                    if (n > max) throw new TrameTropGrandeException(max);
                    return Arrays.copyOf(out, n);
                }
            }
        }

        /**
         * Lit une ligne et la décode en UTF-8.
         *
         * @param max longueur maximale autorisée en octets
         * @return texte de la ligne, ou null si le flux est terminé
         * @throws IOException si la lecture échoue ou si la trame est invalide
         */
        public String lireLigne(int max) throws IOException {
            byte[] b = lireOctets(max);
            return b == null ? null : new String(b, StandardCharsets.UTF_8);
        }
    }
}
