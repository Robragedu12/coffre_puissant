package IHM;

import auth.Controleur;
import auth.SignIn;
import reseau.AdresseServeurAuto;
import reseau.Serveur;

import javax.security.auth.callback.*;
import javax.security.auth.login.LoginContext;
import javax.security.auth.login.LoginException;
import javax.swing.*;
import java.awt.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class CoffreFortUI extends JFrame {

    private static final String PASSWORD_PATTERN =
            "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=!])(?=\\S+$).{8,}$";

    private static final Pattern pattern = Pattern.compile(PASSWORD_PATTERN);

    private static boolean isValid(String password) {
        if (password == null) {
            return false;
        }
        Matcher matcher = pattern.matcher(password);
        return matcher.matches();
    }

    public CoffreFortUI() {
        setTitle("Coffre fort numérique");
        setSize(600, 500);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        setResizable(false);

        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBackground(Color.WHITE);
        panel.setBorder(BorderFactory.createLineBorder(Color.BLACK, 4));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.insets = new Insets(10, 10, 10, 10);

        // Titre
        JLabel titre = new JLabel("Coffre fort numérique");
        titre.setFont(titre.getFont().deriveFont(Font.BOLD, 24f));

        gbc.gridy = 0;
        gbc.insets = new Insets(50, 10, 70, 10);
        panel.add(titre, gbc);

        // Bouton connexion
        JButton btnConnexion = new JButton("Connexion");
        btnConnexion.setPreferredSize(new Dimension(220, 55));

        gbc.gridy = 1;
        gbc.insets = new Insets(0, 10, 15, 10);
        panel.add(btnConnexion, gbc);

        // Bouton création de compte
        JButton btnInscription = new JButton("Crée un compte");
        btnInscription.setPreferredSize(new Dimension(220, 55));

        gbc.gridy = 2;
        gbc.insets = new Insets(0, 10, 10, 10);
        panel.add(btnInscription, gbc);

        // Bouton de modification de compte
        JButton btnModif = new JButton("Modifier le compte");
        btnInscription.setPreferredSize(new Dimension(220, 55));

        gbc.gridy = 3;
        gbc.insets = new Insets(0, 10, 10, 10);
        panel.add(btnModif, gbc);

        // Actions
        btnConnexion.addActionListener(e -> {
            try {
                ouvrirConnexion();
            } catch (LoginException ex) {
                JOptionPane.showMessageDialog(this, ex.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE);
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        });

        btnInscription.addActionListener(e -> {
                try {
                    creeConnexion();
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(
                            this,
                            ex.getMessage(),
                            "Erreur",
                            JOptionPane.ERROR_MESSAGE
                    );
                }

        });

        btnModif.addActionListener(e -> {
            try {
                modifConnexion();
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(
                        this,
                        ex.getMessage(),
                        "Erreur",
                        JOptionPane.ERROR_MESSAGE
                );
            }

            creeConnexion();
        });


        add(panel);
        setVisible(true);
    }

    private void modifConnexion() throws Exception{
        JTextField champId = new JTextField(15);
        JPasswordField champMdp = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(2, 2, 10, 10));

        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);

        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);

        int resultat = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Connexion",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        if (resultat == JOptionPane.OK_OPTION) {

            String id = champId.getText();
            char[] mdp = champMdp.getPassword();

            try {
                System.setProperty(
                        "java.security.auth.login.config",
                        "jaas.config"
                );

                CallbackHandler handler = callbacks -> {
                    for (Callback callback : callbacks) {

                        if (callback instanceof NameCallback nc) {
                            nc.setName(id);

                        } else if (callback instanceof PasswordCallback pc) {
                            pc.setPassword(mdp);

                        } else {
                            throw new UnsupportedCallbackException(callback);
                        }
                    }
                };

                LoginContext lc = new LoginContext("MonAppAuth", handler);

                lc.login();

                JOptionPane.showMessageDialog(this, "Connexion réussie !");
                UpdateMotsDePasse(id);

            } catch (LoginException ex) {

                JOptionPane.showMessageDialog(this, ex.getMessage());

            } finally {
                java.util.Arrays.fill(mdp, '\0');
            }
        }
    }

    private void UpdateMotsDePasse(String id) throws Exception{
        JPasswordField champMdp = new JPasswordField(15);
        JPanel panel = new JPanel(new GridLayout(2, 2, 10, 10));

        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);

        int resultat = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Modification du mot de passe",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        try{
            String mdp = champMdp.getText();
            SignIn signIn = new SignIn();

            if (!isValid(mdp)){
                JOptionPane.showMessageDialog(this, "Mdp Non valide");
                return ;
            }

            signIn.ajoutUtilisateur(mdp, id);

            JOptionPane.showMessageDialog(this, "Modification du compte réussi !");
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, e.getMessage());
        }
    }

    private void ouvrirConnexion() throws Exception {
        JTextField champId = new JTextField(15);
        JPasswordField champMdp = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(2, 2, 10, 10));
        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);
        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);

        int resultat = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Connexion",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        if (resultat == JOptionPane.OK_OPTION) {
            String id = champId.getText();
            char[] mdp = champMdp.getPassword();

            try {
                System.setProperty("java.security.auth.login.config", "jaas.config");

                CallbackHandler handler = callbacks -> {
                    for (Callback callback : callbacks) {
                        if (callback instanceof NameCallback nc) {
                            nc.setName(id);
                        } else if (callback instanceof PasswordCallback pc) {
                            pc.setPassword(mdp);
                        } else {
                            throw new UnsupportedCallbackException(callback);
                        }
                    }
                };

                LoginContext lc = new LoginContext("MonAppAuth", handler);
                lc.login();

                JOptionPane.showMessageDialog(this, "Connexion réussie !");
                dispose();

                final int portServeur = 12345;

                new Thread(() -> {
                    System.out.println("[IHM] Démarrage automatique du serveur...");
                    Serveur.lancerServeur(portServeur);
                }).start();

                Thread.sleep(600);

                String ipDetectee = AdresseServeurAuto.getIPv4("Intel");
                if (ipDetectee == null) {
                    ipDetectee = "127.0.0.1";
                }

                final String ipFinale = ipDetectee;

                // Connexion directe du client sur l'IP réseau détectée (10.163.3.18)
                SwingUtilities.invokeLater(() -> new GestionnaireFichiers(id, ipFinale, portServeur).setVisible(true));

            } catch (LoginException ex) {
                JOptionPane.showMessageDialog(this, "Échec d'authentification : " + ex.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE);
            } finally {
                java.util.Arrays.fill(mdp, '\0');
            }
        }
    }

    private void creeConnexion() {
        JTextField champId = new JTextField(15);
        JPasswordField champMdp = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(2, 2, 10, 10));

        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);

        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);

        int resultat = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Création du compte",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        if (resultat != JOptionPane.OK_OPTION) {
            return;
        }

        try {
            String id = champId.getText().trim();
            String mdp = new String(champMdp.getPassword());
            SignIn signIn = new SignIn();

            if (id.isEmpty() || mdp.isEmpty()) {
                JOptionPane.showMessageDialog(this, "Champs requis vides.", "Erreur", JOptionPane.WARNING_MESSAGE);
                return;
            }

            if (signIn.obtenirId().contains(id)) {
                JOptionPane.showMessageDialog(this, "Identifiant déjà utilisé.", "Erreur", JOptionPane.ERROR_MESSAGE);
                return;
            }

            if (!isValid(mdp)) {
                JOptionPane.showMessageDialog(this, "Le mot de passe doit faire 8 caractères min, inclure une majuscule, une minuscule, un chiffre et un caractère spécial.", "Mot de passe invalide", JOptionPane.WARNING_MESSAGE);
                return;
            }

            signIn.ajoutUtilisateur(mdp, id);
            JOptionPane.showMessageDialog(this, "Création du compte réussie !");
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Erreur : " + e.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE);
        }
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new CoffreFortUI());
    }
}
