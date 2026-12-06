package IHM;

import reseau.ClientReseau;
import reseau.Serveur;

import javax.swing.*;
import java.awt.*;
import javax.net.ssl.SSLException;
import java.net.ConnectException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

public class CoffreFortUI extends JFrame {

    private static final int PORT_SERVEUR = 12345;
    /** Le serveur est embarqué : on s'y connecte en local (le certificat couvre toujours 127.0.0.1).
     *  Pour viser un autre poste : -Dcoffre.hote=IP (le certificat doit alors contenir cette IP). */
    private static final String HOTE = System.getProperty("coffre.hote", "127.0.0.1");
    private static final AtomicBoolean serveurDemarre = new AtomicBoolean(false);

    /** Démarre le serveur embarqué une seule fois (TLS + authentification côté serveur). */
    private static void demarrerServeur() {
        if (serveurDemarre.compareAndSet(false, true)) {
            Thread t = new Thread(() -> {
                System.out.println("[IHM] Démarrage automatique du serveur...");
                Serveur.lancerServeur(PORT_SERVEUR);
            }, "serveur");
            t.setDaemon(true);
            t.start();
        }
    }

    public CoffreFortUI() {
        demarrerServeur();
        String erreurServeur = Serveur.attendreDemarrage(4000);
        if (erreurServeur != null) {
            JOptionPane.showMessageDialog(null, "Le serveur n'a pas pu démarrer :\n\n" + erreurServeur,
                    "Erreur serveur", JOptionPane.ERROR_MESSAGE);
        }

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

        JLabel titre = new JLabel("Coffre fort numérique");
        titre.setFont(titre.getFont().deriveFont(Font.BOLD, 24f));
        gbc.gridy = 0;
        gbc.insets = new Insets(50, 10, 70, 10);
        panel.add(titre, gbc);

        JButton btnConnexion = new JButton("Connexion");
        btnConnexion.setPreferredSize(new Dimension(220, 55));
        gbc.gridy = 1;
        gbc.insets = new Insets(0, 10, 15, 10);
        panel.add(btnConnexion, gbc);

        JButton btnInscription = new JButton("Créer un compte");
        btnInscription.setPreferredSize(new Dimension(220, 55));
        gbc.gridy = 2;
        gbc.insets = new Insets(0, 10, 10, 10);
        panel.add(btnInscription, gbc);

        btnConnexion.addActionListener(e -> ouvrirConnexion());
        btnInscription.addActionListener(e -> creeConnexion());

        add(panel);
        setVisible(true);
    }

    static String messageErreur(Exception ex) {
        String detail = ex.getMessage() != null ? ex.getMessage() : ex.toString();
        if (ex instanceof ConnectException) {
            String cause = Serveur.attendreDemarrage(0);
            return "Impossible de joindre le serveur."
                    + (cause != null ? "\nCause : " + cause : "\nVérifiez qu'il est démarré.");
        }
        if (ex instanceof SSLException) {
            String bas = detail.toLowerCase();
            if (bas.contains("subject alternative") || bas.contains("no name matching") || bas.contains("certificate")) {
                return "Le certificat ne correspond pas à l'adresse du serveur (" + HOTE + ").\n"
                        + "Régénérez-le avec generer_certificat.bat, puis relancez.\n(" + detail + ")";
            }
            return "Erreur de connexion sécurisée (TLS) : " + detail;
        }
        return detail;
    }

    private void ouvrirConnexion() {
        JTextField champId = new JTextField(15);
        JPasswordField champMdp = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(2, 2, 10, 10));
        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);
        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);

        if (JOptionPane.showConfirmDialog(this, panel, "Connexion", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;

        String id = champId.getText().trim().toLowerCase();
        char[] mdp = champMdp.getPassword();
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));

        new Thread(() -> {
            ClientReseau client = null;
            try {
                client = new ClientReseau(HOTE, PORT_SERVEUR);
                client.authentifier(id, mdp); // vérifié CÔTÉ SERVEUR (JAAS) : le mot de passe n'est jamais envoyé
                ClientReseau session = client;
                SwingUtilities.invokeLater(() -> {
                    dispose();
                    new GestionnaireFichiers(session, id).setVisible(true);
                });
            } catch (Exception ex) {
                if (client != null) client.close();
                String msg = messageErreur(ex);
                SwingUtilities.invokeLater(() ->
                        JOptionPane.showMessageDialog(this, "Échec de connexion : " + msg, "Erreur", JOptionPane.ERROR_MESSAGE));
            } finally {
                Arrays.fill(mdp, '\0');
                SwingUtilities.invokeLater(() -> setCursor(Cursor.getDefaultCursor()));
            }
        }).start();
    }

    private void creeConnexion() {
        JTextField champId = new JTextField(15);
        JPasswordField champMdp = new JPasswordField(15);
        JPasswordField champConfirm = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(3, 2, 10, 10));
        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);
        panel.add(new JLabel("Mot de passe :"));
        panel.add(champMdp);
        panel.add(new JLabel("Confirmer :"));
        panel.add(champConfirm);

        if (JOptionPane.showConfirmDialog(this, panel, "Création du compte", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;

        String id = champId.getText().trim().toLowerCase();
        char[] mdp = champMdp.getPassword();
        char[] confirm = champConfirm.getPassword();

        if (id.isEmpty() || mdp.length == 0) {
            JOptionPane.showMessageDialog(this, "Champs requis vides.", "Erreur", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (!Arrays.equals(mdp, confirm)) {
            Arrays.fill(mdp, '\0');
            Arrays.fill(confirm, '\0');
            JOptionPane.showMessageDialog(this, "Les deux mots de passe sont différents.", "Erreur", JOptionPane.WARNING_MESSAGE);
            return;
        }
        Arrays.fill(confirm, '\0');
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));

        new Thread(() -> {
            try (ClientReseau client = new ClientReseau(HOTE, PORT_SERVEUR)) {
                // Contrôle de robustesse du mot de passe fait côté client (le serveur ne le voit jamais)
                client.inscrire(id, mdp);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Création du compte réussie !\n\nAttention : votre mot de passe chiffre vos fichiers.\n"
                                + "S'il est perdu, vos fichiers sont définitivement illisibles.",
                        "Compte créé", JOptionPane.INFORMATION_MESSAGE));
            } catch (Exception ex) {
                String msg = messageErreur(ex);
                SwingUtilities.invokeLater(() ->
                        JOptionPane.showMessageDialog(this, msg, "Inscription impossible", JOptionPane.WARNING_MESSAGE));
            } finally {
                Arrays.fill(mdp, '\0');
                SwingUtilities.invokeLater(() -> setCursor(Cursor.getDefaultCursor()));
            }
        }).start();
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(CoffreFortUI::new);
    }
}