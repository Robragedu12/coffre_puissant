package auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Gère les comptes enregistrés côté serveur.
 *
 * Le fichier users.json ne contient que des hachages de secrets
 * d'authentification.
 */
public class SignIn {

    private static final Object VERROU = new Object();
    private static final Pattern PAIRE = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]+)\"");

    /** Retourne le chemin du fichier des comptes, éventuellement configuré par propriété système. */
    public static Path cheminUsers() {
        return Path.of(System.getProperty("coffre.users", "users.json"));
    }

    /**
     * Crée un compte après validation de l'identifiant et du secret.
     *
     * @param login identifiant du compte
     * @param secretAuth secret d'authentification dérivé par le client
     * @return true si le compte a été créé, false si les données
     *         sont invalides ou si l'identifiant existe déjà
     * @throws IOException si le fichier des comptes ne peut pas être lu ou écrit
     */
    public static boolean creerUtilisateur(String login, String secretAuth) throws IOException {
        if (!MotDePasse.loginValide(login) || !MotDePasse.secretAuthValide(secretAuth)) return false;
        String hash;
        try {
            hash = MotDePasse.hasher(secretAuth.toCharArray());
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
        synchronized (VERROU) {
            Map<String, String> users = lireUtilisateurs();
            if (users.containsKey(login)) return false;
            users.put(login, hash);
            ecrireUtilisateurs(users);
            return true;
        }
    }

    /**
     * Remplace le secret d'authentification d'un compte existant.
     *
     * @param login identifiant du compte
     * @param secretAuthNouveau nouveau secret d'authentification dérivé par le client
     * @return true si le compte existe et a été modifié
     * @throws IOException si le fichier des comptes ne peut pas être lu ou écrit
     */
    public static boolean changerMotDePasse(String login, String secretAuthNouveau) throws IOException {
        if (!MotDePasse.loginValide(login) || !MotDePasse.secretAuthValide(secretAuthNouveau)) return false;
        String hash;
        try {
            hash = MotDePasse.hasher(secretAuthNouveau.toCharArray());
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
        synchronized (VERROU) {
            Map<String, String> users = lireUtilisateurs();
            if (!users.containsKey(login)) return false;
            users.put(login, hash);
            ecrireUtilisateurs(users);
            return true;
        }
    }

    /**
     * Lit les comptes enregistrés.
     *
     * @return association entre identifiants et hachages
     * @throws IOException si le fichier existe mais ne peut pas être lu
     */
    public static Map<String, String> lireUtilisateurs() throws IOException {
        Map<String, String> map = new LinkedHashMap<>();
        Path f = cheminUsers();
        if (!Files.exists(f)) return map;
        Matcher m = PAIRE.matcher(Files.readString(f, StandardCharsets.UTF_8));
        while (m.find()) map.put(m.group(1), m.group(2));
        return map;
    }

    /**
     * Écrit les comptes dans un fichier temporaire, puis remplace le fichier
     * principal.
     */
    private static void ecrireUtilisateurs(Map<String, String> users) throws IOException {
        String entrees = users.entrySet().stream()
                .map(e -> "  \"" + e.getKey() + "\": \"" + e.getValue() + "\"")
                .collect(Collectors.joining(",\n"));
        Path f = cheminUsers().toAbsolutePath();
        Path tmp = f.resolveSibling(f.getFileName() + ".tmp");
        Files.writeString(tmp, "{\n" + entrees + "\n}", StandardCharsets.UTF_8);
        try {
            Files.move(tmp, f, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, f, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
