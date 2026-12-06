package reseau;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/** Protocole texte (une valeur par ligne) avec des tailles de ligne BORNÉES. */
public final class Trame {

    public static final int MAX_CMD = 32;
    public static final int MAX_LOGIN = 64;
    public static final int MAX_SECRET = 64;
    public static final int MAX_ID = 64;
    public static final int MAX_NOM = 2048;      // nom chiffré en Base64
    public static final int MAX_STATUT = 4096;   // réponses courtes du serveur

    public static final long TAILLE_MAX_FICHIER = 50_000_000L; // 50 Mo en clair
    public static final long TAILLE_MAX_CHIFFRE = TAILLE_MAX_FICHIER + CryptoCoffre.SURCOUT;
    /** Longueur maximale d'une ligne de données en Base64. */
    public static final int MAX_DONNEES = (int) (((TAILLE_MAX_CHIFFRE + 2) / 3) * 4);

    private Trame() {}

    public static class TrameTropGrandeException extends IOException {
        public TrameTropGrandeException(int max) {
            super("Trame trop volumineuse (maximum " + max + " octets)");
        }
    }

    public static void ecrire(OutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.UTF_8));
        out.write('\n');
        out.flush();
    }

    public static void ecrireBase64(OutputStream out, byte[] donnees) throws IOException {
        out.write(Base64.getEncoder().encode(donnees));
        out.write('\n');
        out.flush();
    }

    /** Lecteur de lignes qui refuse toute ligne dépassant une taille maximale. */
    public static final class Lecteur {
        private final InputStream in;
        private final byte[] buf = new byte[65536];
        private int pos = 0, lim = 0;

        public Lecteur(InputStream in) {
            this.in = in;
        }

        /** @return la ligne (sans le retour à la ligne), ou null en fin de flux. */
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

        public String lireLigne(int max) throws IOException {
            byte[] b = lireOctets(max);
            return b == null ? null : new String(b, StandardCharsets.UTF_8);
        }
    }
}
