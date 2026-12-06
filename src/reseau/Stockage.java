package reseau;

import auth.Validation;

import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/** Stockage serveur : ne contient que des octets chiffrés et des noms chiffrés. */
public class Stockage {

    public static class ErreurStockage extends Exception {
        public ErreurStockage(String message) {
            super(message);
        }
    }

    private static final String UUID_ENC = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.enc";
    private static final Pattern ID = Pattern.compile("^" + UUID_ENC + "$");
    private static final Pattern NOM = Pattern.compile("^[A-Za-z0-9+/=]{1,2048}$");
    private static final Pattern LIGNE_META = Pattern.compile("^[A-Za-z0-9+/=]{1,2048};" + UUID_ENC + ";[0-9]+$");

    public static Path racine() {
        return Paths.get(System.getProperty("coffre.stockage", "stockage_serveur/coffres"));
    }

    public static boolean nomValide(String nomChiffreBase64) {
        return nomChiffreBase64 != null && NOM.matcher(nomChiffreBase64).matches();
    }

    /** Dossier de l'utilisateur, garanti à l'intérieur de la racine. */
    private static Path dossier(String utilisateur) throws ErreurStockage {
        if (!Validation.loginValide(utilisateur)) throw new ErreurStockage("Utilisateur invalide.");
        Path racine = racine().toAbsolutePath().normalize();
        Path d = racine.resolve(utilisateur).normalize();
        if (!d.startsWith(racine) || d.equals(racine)) throw new ErreurStockage("Utilisateur invalide.");
        return d;
    }

    private static Path fichier(Path dossierUser, String idStockage) throws ErreurStockage {
        if (idStockage == null || !ID.matcher(idStockage).matches()) throw new ErreurStockage("Identifiant de fichier invalide.");
        return dossierUser.resolve(idStockage);
    }

    public static synchronized String sauvegarderFichier(String utilisateur, String nomChiffreBase64, byte[] donneesChiffrees)
            throws ErreurStockage, IOException {
        if (!nomValide(nomChiffreBase64)) throw new ErreurStockage("Nom de fichier invalide.");
        Path dossierUser = dossier(utilisateur);
        Files.createDirectories(dossierUser);
        String idStockage = UUID.randomUUID() + ".enc";
        Files.write(dossierUser.resolve(idStockage), donneesChiffrees, StandardOpenOption.CREATE_NEW);

        String ligneMeta = nomChiffreBase64 + ";" + idStockage + ";" + donneesChiffrees.length + "\n";
        Files.writeString(dossierUser.resolve("metadata.txt"), ligneMeta, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        return idStockage;
    }

    public static byte[] lireFichier(String utilisateur, String idStockage) throws ErreurStockage, IOException {
        Path chemin = fichier(dossier(utilisateur), idStockage);
        if (!Files.isRegularFile(chemin)) throw new ErreurStockage("Fichier introuvable sur le serveur.");
        return Files.readAllBytes(chemin);
    }

    public static synchronized List<String> listerFichiers(String utilisateur) throws ErreurStockage, IOException {
        Path meta = dossier(utilisateur).resolve("metadata.txt");
        if (!Files.exists(meta)) return Collections.emptyList();
        List<String> valides = new ArrayList<>();
        for (String ligne : Files.readAllLines(meta)) {
            if (LIGNE_META.matcher(ligne).matches()) valides.add(ligne);
        }
        return valides;
    }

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
}
