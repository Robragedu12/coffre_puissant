package auth;

import javax.security.auth.Subject;
import javax.security.auth.callback.*;
import javax.security.auth.login.LoginException;
import javax.security.auth.spi.LoginModule;
import java.io.IOException;
import java.security.Principal;
import java.util.Map;

/**
 * Module JAAS d'authentification exécuté côté serveur.
 *
 * Le secret reçu par le callback est dérivé par le client. Le module le
 * vérifie contre le hachage enregistré et ajoute l'identité authentifiée au
 * sujet JAAS.
 */
public class Login implements LoginModule {

    private Subject subject;
    private CallbackHandler callbackHandler;
    private boolean succeeded = false;
    private String username;
    private Principal userPrincipal;

    /** Initialise le module avec le sujet JAAS et le gestionnaire de callbacks. */
    @Override
    public void initialize(Subject subject, CallbackHandler callbackHandler,
                           Map<String, ?> sharedState, Map<String, ?> options) {
        this.subject = subject;
        this.callbackHandler = callbackHandler;
    }

    /** Vérifie les identifiants transmis par JAAS. */
    @Override
    public boolean login() throws LoginException {
        if (callbackHandler == null) throw new LoginException("Configuration JAAS incomplète");

        NameCallback nameCallback = new NameCallback("Identifiant : ");
        PasswordCallback passwordCallback = new PasswordCallback("Mot de passe : ", false);

        try {
            callbackHandler.handle(new Callback[]{nameCallback, passwordCallback});
            String user = nameCallback.getName();
            char[] secret = passwordCallback.getPassword();
            passwordCallback.clearPassword();

            if (user == null || secret == null) throw new LoginException("Identifiants manquants");

            String stocke = SignIn.lireUtilisateurs().get(user);
            boolean ok;
            if (stocke == null) {
                MotDePasse.verifierFactice(secret);
                ok = false;
            } else {
                ok = MotDePasse.verifier(secret, stocke);
            }
            java.util.Arrays.fill(secret, '\0');

            if (!ok) throw new LoginException("Identifiant ou mot de passe incorrect");
            username = user;
            succeeded = true;
            return true;
        } catch (IOException | UnsupportedCallbackException e) {
            throw new LoginException("Erreur d'authentification : " + e.getMessage());
        }
    }

    /** Ajoute l'identité authentifiée au sujet JAAS. */
    @Override
    public boolean commit() {
        if (!succeeded) return false;
        userPrincipal = () -> username;
        subject.getPrincipals().add(userPrincipal);
        return true;
    }

    /** Annule l'authentification en cours et nettoie l'identité associée. */
    @Override
    public boolean abort() {
        if (!succeeded) return false;
        logout();
        return true;
    }

    /** Retire du sujet l'identité établie par ce module. */
    @Override
    public boolean logout() {
        if (userPrincipal != null) subject.getPrincipals().remove(userPrincipal);
        succeeded = false;
        username = null;
        userPrincipal = null;
        return true;
    }
}
