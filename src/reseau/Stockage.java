package reseau;

import auth.MotDePasse;

import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Gère les fichiers chiffrés et leurs métadonnées sur le serveur.
 *
 * Le stockage ne manipule pas le contenu en clair. Chaque utilisateur dispose
 * de son propre répertoire sous la racine configurée.
 */
public class Stockage {

    /** Signale une erreur de validation ou d'accès au stockage. */
    public static class ErreurStockage extends Exception {
        /** Crée une erreur de stockage avec un message explicatif. */
        public ErreurStockage(String message) {
            super(message);
        }
    }

    private static final String UUID_ENC = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.enc";
    private static final Pattern ID = Pattern.compile("^" + UUID_ENC + "$");
    private static final Pattern NOM = Pattern.compile("^[A-Za-z0-9+/=]{1,2048}$");
    private static final Pattern LIGNE_META = Pattern.compile("^[A-Za-z0-9+/=]{1,2048};" + UUID_ENC + ";[0-9]+$");

    /** Retourne la racine de stockage configurée pour les coffres utilisateurs. */
    public static Path racine() {
        return Paths.get(System.getProperty("coffre.stockage", "stockage_serveur/coffres"));
    }

    /** Vérifie le format Base64 du nom de fichier chiffré. */
    public static boolean nomValide(String nomChiffreBase64) {
        return nomChiffreBase64 != null && NOM.matcher(nomChiffreBase64).matches();
    }

    /** Dossier de l'utilisateur, garanti à l'intérieur de la racine. */
    private static Path dossier(String utilisateur) throws ErreurStockage {
        if (!MotDePasse.loginValide(utilisateur)) throw new ErreurStockage("Utilisateur invalide.");
        Path racine = racine().toAbsolutePath().normalize();
        Path d = racine.resolve(utilisateur).normalize();
        if (!d.startsWith(racine) || d.equals(racine)) throw new ErreurStockage("Utilisateur invalide.");
        return d;
    }

    private static Path fichier(Path dossierUser, String idStockage) throws ErreurStockage {
        if (idStockage == null || !ID.matcher(idStockage).matches()) throw new ErreurStockage("Identifiant de fichier invalide.");
        return dossierUser.resolve(idStockage);
    }

    /**
     * Enregistre le contenu chiffré et ajoute ses métadonnées.
     *
     * @param utilisateur identifiant du propriétaire
     * @param nomChiffreBase64 nom chiffré encodé en Base64
     * @param donneesChiffrees contenu déjà chiffré
     * @return identifiant de stockage généré
     * @throws ErreurStockage si l'utilisateur ou le nom est invalide
     * @throws IOException si les fichiers ne peuvent pas être écrits
     */
    public static synchronized String sauvegarderFichier(String utilisateur, String nomChiffreBase64, byte[] donneesChiffrees)
            throws ErreurStockage, IOException {
        if (!nomValide(nomChiffreBase64)) throw new ErreurStockage("Nom de fichier invalide.");
        Path dossierUser = dossier(utilisateur);
        long utilise = octetsUtilises(utilisateur);
        
        if (utilise + donneesChiffrees.length > quotaOctets()) {
            throw new ErreurStockage("Quota de stockage dépassé (" + utilise + " / " + quotaOctets() + " octets utilisés).");
        }
        
        Files.createDirectories(dossierUser);
        String idStockage = UUID.randomUUID() + ".enc";
        Files.write(dossierUser.resolve(idStockage), donneesChiffrees, StandardOpenOption.CREATE_NEW);

        String ligneMeta = nomChiffreBase64 + ";" + idStockage + ";" + donneesChiffrees.length + "\n";
        Files.writeString(dossierUser.resolve("metadata.txt"), ligneMeta, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        return idStockage;
    }

    /**
     * Lit le contenu chiffré d'un fichier appartenant à l'utilisateur.
     *
     * @param utilisateur identifiant du propriétaire
     * @param idStockage identifiant de stockage
     * @return octets chiffrés du fichier
     * @throws ErreurStockage si l'utilisateur ou l'identifiant est invalide, ou si le fichier est absent
     * @throws IOException si le fichier ne peut pas être lu
     */
    public static byte[] lireFichier(String utilisateur, String idStockage) throws ErreurStockage, IOException {
        Path chemin = fichier(dossier(utilisateur), idStockage);
        if (!Files.isRegularFile(chemin)) throw new ErreurStockage("Fichier introuvable sur le serveur.");
        return Files.readAllBytes(chemin);
    }

    /**
     * Lit les métadonnées valides des fichiers d'un utilisateur.
     *
     * @param utilisateur identifiant du propriétaire
     * @return lignes de métadonnées valides, ou liste vide si aucune n'existe
     * @throws ErreurStockage si l'identifiant utilisateur est invalide
     * @throws IOException si le fichier de métadonnées ne peut pas être lu
     */
    public static synchronized List<String> listerFichiers(String utilisateur) throws ErreurStockage, IOException {
        Path meta = dossier(utilisateur).resolve("metadata.txt");
        if (!Files.exists(meta)) return Collections.emptyList();
        List<String> valides = new ArrayList<>();
        for (String ligne : Files.readAllLines(meta)) {
            if (LIGNE_META.matcher(ligne).matches()) valides.add(ligne);
        }
        return valides;
    }

    /**
     * Supprime un fichier et retire ses métadonnées.
     *
     * @param utilisateur identifiant du propriétaire
     * @param idStockage identifiant de stockage
     * @return true si le fichier ou ses métadonnées ont été supprimés
     * @throws ErreurStockage si l'utilisateur ou l'identifiant est invalide
     * @throws IOException si le fichier ou les métadonnées ne peuvent pas être modifiés
     */
    public static synchronized boolean supprimerFichier(String utilisateur, String idStockage) throws ErreurStockage, IOException {
        Path dossierUser = dossier(utilisateur);
        boolean fichierSupprime = Files.deleteIfExists(fichier(dossierUser, idStockage));

        boolean metaModifiee = false;
        Path meta = dossierUser.resolve("metadata.txt");
        if (Files.exists(meta)) {
            List<String> restantes = new ArrayList<>();
            List<String> lignes = Files.readAllLines(meta);
            for (String ligne : lignes) {
                String[] parts = ligne.split(";");
                if (parts.length >= 2 && parts[1].equals(idStockage)) continue;
                restantes.add(ligne);
            }
            if (restantes.size() < lignes.size()) {
                metaModifiee = true;
                if (restantes.isEmpty()) Files.deleteIfExists(meta);
                else Files.write(meta, restantes);
            }
        }
        return fichierSupprime || metaModifiee;
    }
    
    /** Quota par utilisateur, en octets CHIFFRÉS (défaut 100 Mo). Réglable avec -Dcoffre.quota=... */
    public static long quotaOctets() {
        return Long.getLong("coffre.quota", 100_000_000L);
    }
    
    /** Espace occupé par l'utilisateur = somme des tailles des fichiers .enc réellement présents sur le disque. */
    public static synchronized long octetsUtilises(String utilisateur) throws ErreurStockage, IOException {
        Path d = dossier(utilisateur);
        if (!Files.isDirectory(d)) return 0;
        long total = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(d, "*.enc")) {
            for (Path p : ds) total += Files.size(p);
        }
        return total;
    }
}
