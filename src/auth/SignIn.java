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

/** Gestion de users.json (côté serveur). Stocke uniquement des hachages. */
public class SignIn {

    private static final Object VERROU = new Object();
    private static final Pattern PAIRE = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]+)\"");

    public static Path cheminUsers() {
        return Path.of(System.getProperty("coffre.users", "users.json"));
    }

    /** @return false si l'identifiant est invalide ou déjà utilisé. */
    public boolean creerUtilisateur(String login, String secretAuth) throws IOException {
        if (!Validation.loginValide(login) || !Validation.secretAuthValide(secretAuth)) return false;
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

    public static Map<String, String> lireUtilisateurs() throws IOException {
        Map<String, String> map = new LinkedHashMap<>();
        Path f = cheminUsers();
        if (!Files.exists(f)) return map;
        Matcher m = PAIRE.matcher(Files.readString(f, StandardCharsets.UTF_8));
        while (m.find()) map.put(m.group(1), m.group(2));
        return map;
    }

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

    public List<String> obtenirId() throws IOException {
        return new ArrayList<>(lireUtilisateurs().keySet());
    }
}
