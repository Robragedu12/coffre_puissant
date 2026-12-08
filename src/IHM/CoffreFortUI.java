package IHM;

import auth.MotDePasse;
import reseau.ClientReseau;

import javax.swing.*;
import java.awt.*;
import javax.net.ssl.SSLException;
import java.net.ConnectException;
import java.util.Arrays;

/**
 * Fenêtre d'accueil permettant de se connecter ou de créer un compte.
 *
 * L'interface agit comme client : le serveur doit être démarré séparément.
 */
public class CoffreFortUI extends JFrame {

    private static final int PORT_SERVEUR = 12345;
    /** Pour viser un autre poste : -Dcoffre.hote=IP (le certificat doit alors contenir cette IP). */
    private static final String HOTE = System.getProperty("coffre.hote", "127.0.0.1");

    /** Construit et affiche la fenêtre d'accueil. */
    public CoffreFortUI() {
        setTitle("Coffre fort numérique");
        setSize(600, 560);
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

        JButton btnChangerMotDePasse = new JButton("Changer le mot de passe");
        btnChangerMotDePasse.setPreferredSize(new Dimension(220, 55));
        gbc.gridy = 3;
        gbc.insets = new Insets(0, 10, 10, 10);
        panel.add(btnChangerMotDePasse, gbc);

        btnConnexion.addActionListener(e -> ouvrirConnexion());
        btnInscription.addActionListener(e -> creeConnexion());
        btnChangerMotDePasse.addActionListener(e -> changerMotDePasse());

        add(panel);
        setVisible(true);
    }

    /**
     * Convertit une exception réseau ou TLS en message destiné à l'utilisateur.
     *
     * @param ex exception rencontrée pendant la communication avec le serveur
     * @return message d'erreur compréhensible
     */
    static String messageErreur(Exception ex) {
        String detail = ex.getMessage() != null ? ex.getMessage() : ex.toString();
        if (ex instanceof ConnectException) {
            return "Impossible de joindre le serveur."
                    + "\nLancez demarrer_serveur.bat sur l'ordinateur serveur.";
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

    /** Demande les identifiants et ouvre une session auprès du serveur. */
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

    /** Demande les informations nécessaires et crée un compte sur le serveur. */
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

    /** Authentifie l'utilisateur avant de changer son mot de passe. */
    private void changerMotDePasse() {
        JTextField champId = new JTextField(15);
        JPasswordField ancienMdp = new JPasswordField(15);
        JPasswordField nouveauMdp = new JPasswordField(15);
        JPasswordField confirmation = new JPasswordField(15);

        JPanel panel = new JPanel(new GridLayout(4, 2, 10, 10));
        panel.add(new JLabel("Identifiant :"));
        panel.add(champId);
        panel.add(new JLabel("Mot de passe actuel :"));
        panel.add(ancienMdp);
        panel.add(new JLabel("Nouveau mot de passe :"));
        panel.add(nouveauMdp);
        panel.add(new JLabel("Confirmer le nouveau mot de passe :"));
        panel.add(confirmation);

        if (JOptionPane.showConfirmDialog(this, panel, "Changer le mot de passe",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;

        String id = champId.getText().trim().toLowerCase();
        char[] ancien = ancienMdp.getPassword();
        char[] nouveau = nouveauMdp.getPassword();
        char[] confirme = confirmation.getPassword();

        if (!Arrays.equals(nouveau, confirme)) {
            Arrays.fill(ancien, '\0');
            Arrays.fill(nouveau, '\0');
            Arrays.fill(confirme, '\0');
            JOptionPane.showMessageDialog(this, "Les deux nouveaux mots de passe sont différents.",
                    "Erreur", JOptionPane.WARNING_MESSAGE);
            return;
        }
        Arrays.fill(confirme, '\0');
        if (!MotDePasse.mdpFort(nouveau)) {
            Arrays.fill(ancien, '\0');
            Arrays.fill(nouveau, '\0');
            JOptionPane.showMessageDialog(this,
                    "Le mot de passe doit faire 8 caractères minimum et inclure une majuscule, une minuscule, un chiffre et un caractère spécial.",
                    "Mot de passe invalide", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int confirmationChangement = JOptionPane.showConfirmDialog(this,
                "Les fichiers déjà enregistrés sont chiffrés avec l'ancien mot de passe. "
                        + "Après le changement, ils seront illisibles. Continuer ?",
                "Attention : fichiers existants", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (confirmationChangement != JOptionPane.YES_OPTION) {
            Arrays.fill(ancien, '\0');
            Arrays.fill(nouveau, '\0');
            return;
        }

        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        new Thread(() -> {
            try (ClientReseau client = new ClientReseau(HOTE, PORT_SERVEUR)) {
                client.authentifier(id, ancien);
                client.changerMotDePasse(nouveau);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Mot de passe modifié. Les fichiers chiffrés avec l'ancien mot de passe ne sont plus accessibles.",
                        "Mot de passe modifié", JOptionPane.INFORMATION_MESSAGE));
            } catch (Exception ex) {
                String msg = messageErreur(ex);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Modification impossible : " + msg, "Erreur", JOptionPane.ERROR_MESSAGE));
            } finally {
                Arrays.fill(ancien, '\0');
                Arrays.fill(nouveau, '\0');
                SwingUtilities.invokeLater(() -> setCursor(Cursor.getDefaultCursor()));
            }
        }, "changement-mot-de-passe").start();
    }

    /**
     * Lance l'interface graphique sur le thread de traitement Swing.
     *
     * @param args arguments de lancement, non utilisés
     */
    public static void main(String[] args) {
        SwingUtilities.invokeLater(CoffreFortUI::new);
    }
}