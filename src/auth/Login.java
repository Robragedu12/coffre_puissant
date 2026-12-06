package auth;

import javax.security.auth.Subject;
import javax.security.auth.callback.*;
import javax.security.auth.login.LoginException;
import javax.security.auth.spi.LoginModule;
import java.io.IOException;
import java.security.Principal;
import java.util.Map;

/**
 * Module JAAS exécuté CÔTÉ SERVEUR.
 * Le "mot de passe" reçu par le callback est le secret d'authentification dérivé par le client.
 */
public class Login implements LoginModule {

    private Subject subject;
    private CallbackHandler callbackHandler;
    private boolean succeeded = false;
    private String username;
    private Principal userPrincipal;

    @Override
    public void initialize(Subject subject, CallbackHandler callbackHandler,
                           Map<String, ?> sharedState, Map<String, ?> options) {
        this.subject = subject;
        this.callbackHandler = callbackHandler;
    }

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

    @Override
    public boolean commit() {
        if (!succeeded) return false;
        userPrincipal = () -> username;
        subject.getPrincipals().add(userPrincipal);
        return true;
    }

    @Override
    public boolean abort() {
        if (!succeeded) return false;
        logout();
        return true;
    }

    @Override
    public boolean logout() {
        if (userPrincipal != null) subject.getPrincipals().remove(userPrincipal);
        succeeded = false;
        username = null;
        userPrincipal = null;
        return true;
    }
}
