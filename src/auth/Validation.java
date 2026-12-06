package auth;

import java.nio.CharBuffer;
import java.util.regex.Pattern;

/** Règles de validation partagées par le client et le serveur. */
public final class Validation {

    // Minuscules uniquement : évite que "Bob" et "bob" partagent le même dossier sous Windows
    private static final Pattern LOGIN = Pattern.compile("^[a-z0-9_-]{3,32}$");
    private static final Pattern RESERVES = Pattern.compile("^(con|prn|aux|nul|com[1-9]|lpt[1-9])$");
    private static final Pattern MDP_FORT =
            Pattern.compile("^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=!])(?=\\S+$).{8,}$");
    // 32 octets encodés en Base64 = 43 caractères + "="
    private static final Pattern SECRET_AUTH = Pattern.compile("^[A-Za-z0-9+/]{43}=$");

    private Validation() {}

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
}
