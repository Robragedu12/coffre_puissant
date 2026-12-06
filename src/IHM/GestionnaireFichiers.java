package IHM;

import reseau.ClientReseau;
import reseau.ClientReseau.FichierDistant;

import javax.crypto.AEADBadTagException;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/**
 * Interface de gestion des fichiers chiffrés associés à une session.
 *
 * Les opérations réseau sont exécutées en arrière-plan pour préserver la
 * réactivité de l'interface.
 */
public class GestionnaireFichiers extends JFrame {

    private final ClientReseau client;
    private final String login;

    private final DefaultListModel<FichierDistant> modele = new DefaultListModel<>();
    private final JList<FichierDistant> liste = new JList<>(modele);

    /**
     * Crée la fenêtre de gestion et charge la liste des fichiers du compte.
     *
     * @param client client réseau authentifié utilisé pour les opérations
     * @param login identifiant du compte connecté
     */
    public GestionnaireFichiers(ClientReseau client, String login) {
        super("Gestionnaire de fichiers sécurisé");
        this.client = client;
        this.login = login;

        setDefaultCloseOperation(EXIT_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                client.close(); // ferme la session et efface le mot de passe de la mémoire
            }
        });

        JPanel contenu = new JPanel(new BorderLayout(10, 10));
        contenu.setBorder(new EmptyBorder(15, 15, 15, 15));
        setContentPane(contenu);

        JLabel titre = new JLabel("Bienvenue : " + login.toUpperCase(), SwingConstants.CENTER);
        titre.setFont(titre.getFont().deriveFont(Font.BOLD, 14f));
        contenu.add(titre, BorderLayout.NORTH);

        liste.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        liste.setCellRenderer(new LigneRenderer());
        liste.setFixedCellHeight(34);
        JScrollPane scroll = new JScrollPane(liste);
        scroll.setBorder(BorderFactory.createLineBorder(Color.BLACK, 2));
        scroll.setPreferredSize(new Dimension(450, 230));
        contenu.add(scroll, BorderLayout.CENTER);

        JPanel boutons = new JPanel(new GridLayout(1, 3, 25, 0));
        boutons.setBorder(new EmptyBorder(10, 0, 5, 0));
        JButton btnAjouter = new JButton("Ajouter");
        JButton btnObtenir = new JButton("Obtenir");
        JButton btnSupprimer = new JButton("Supprimer");
        Dimension dim = new Dimension(100, 55);
        for (JButton b : new JButton[]{btnAjouter, btnObtenir, btnSupprimer}) {
            b.setPreferredSize(dim);
            boutons.add(b);
        }
        contenu.add(boutons, BorderLayout.SOUTH);

        btnAjouter.addActionListener(e -> actionAjouter());
        btnObtenir.addActionListener(e -> actionObtenir());
        btnSupprimer.addActionListener(e -> actionSupprimer());

        pack();
        setMinimumSize(getSize());
        setLocationRelativeTo(null);

        rafraichirListe();
    }

    /** Affiche une erreur sur le thread Swing. */
    private void erreur(String titre, String message) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, message, titre, JOptionPane.ERROR_MESSAGE));
    }

    /** Ouvre un sélecteur puis envoie le fichier choisi au serveur. */
    private void actionAjouter() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File fichier = chooser.getSelectedFile();

        new Thread(() -> {
            try {
                String id = client.envoyer(fichier.toPath());
                SwingUtilities.invokeLater(() ->
                        JOptionPane.showMessageDialog(this, "Fichier chiffré et envoyé avec succès !\nID : " + id));
                rafraichirListe();
            } catch (Exception ex) {
                erreur("Erreur lors de l'envoi", ex.getMessage());
            }
        }).start();
    }

    /** Récupère le fichier sélectionné et propose son enregistrement ou son affichage. */
    private void actionObtenir() {
        FichierDistant f = liste.getSelectedValue();
        if (f == null) {
            JOptionPane.showMessageDialog(this, "Veuillez sélectionner un fichier dans la liste.", "Sélection requise", JOptionPane.WARNING_MESSAGE);
            return;
        }

        new Thread(() -> {
            try {
                byte[] donnees = client.lire(f.id());
                SwingUtilities.invokeLater(() -> proposerSortie(f, donnees));
            } catch (AEADBadTagException ex) {
                erreur("Déchiffrement impossible", "Le fichier a été modifié sur le serveur ou le mot de passe est incorrect.");
            } catch (Exception ex) {
                erreur("Erreur lors de la lecture", ex.getMessage());
            }
        }).start();
    }

    /** Fichier déchiffré en mémoire : l'utilisateur choisit de l'enregistrer ou de l'afficher. */
    private void proposerSortie(FichierDistant f, byte[] donnees) {
        boolean affichable = donnees.length <= 1_000_000;
        Object[] options = affichable ? new Object[]{"Enregistrer…", "Afficher le texte", "Annuler"}
                                      : new Object[]{"Enregistrer…", "Annuler"};
        int choix = JOptionPane.showOptionDialog(this,
                "« " + f.nom() + " » déchiffré (" + donnees.length + " octets).",
                "Fichier déchiffré", JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE,
                null, options, options[0]);

        if (choix == 0) {
            JFileChooser chooser = new JFileChooser();
            chooser.setSelectedFile(new File(f.nom()));
            if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                try {
                    Files.write(chooser.getSelectedFile().toPath(), donnees);
                } catch (Exception ex) {
                    erreur("Erreur d'enregistrement", ex.getMessage());
                }
            }
        } else if (choix == 1 && affichable) {
            JTextArea zone = new JTextArea(new String(donnees, StandardCharsets.UTF_8), 10, 30);
            zone.setEditable(false);
            JOptionPane.showMessageDialog(this, new JScrollPane(zone), "Contenu déchiffré de : " + f.nom(), JOptionPane.INFORMATION_MESSAGE);
        }
    }

    /** Demande confirmation avant de supprimer du serveur le fichier sélectionné. */
    private void actionSupprimer() {
        FichierDistant f = liste.getSelectedValue();
        if (f == null) {
            JOptionPane.showMessageDialog(this, "Veuillez sélectionner un fichier à supprimer.", "Sélection requise", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (JOptionPane.showConfirmDialog(this, "Voulez-vous vraiment supprimer ce fichier du serveur ?", "Confirmation",
                JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;

        new Thread(() -> {
            try {
                client.supprimer(f.id());
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this, "Fichier supprimé avec succès."));
                rafraichirListe();
            } catch (Exception ex) {
                erreur("Erreur", ex.getMessage());
            }
        }).start();
    }

    /** Recharge la liste des fichiers sans bloquer l'interface. */
    private void rafraichirListe() {
        new Thread(() -> {
            try {
                List<FichierDistant> fichiers = client.lister();
                SwingUtilities.invokeLater(() -> {
                    modele.clear();
                    fichiers.forEach(modele::addElement);
                });
            } catch (Exception ex) {
                erreur("Erreur de connexion", "Impossible de récupérer la liste : " + ex.getMessage());
            }
        }).start();
    }

    private static class LigneRenderer implements ListCellRenderer<FichierDistant> {
        /** Construit une ligne présentant le nom et la taille d'un fichier distant. */
        @Override
        public Component getListCellRendererComponent(JList<? extends FichierDistant> list, FichierDistant v,
                                                      int index, boolean selected, boolean focus) {
            JPanel p = new JPanel(new BorderLayout());
            p.setBorder(BorderFactory.createCompoundBorder(
                    new EmptyBorder(2, 4, 2, 4),
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(Color.BLACK, 2, true),
                            new EmptyBorder(3, 10, 3, 10))));
            p.add(new JLabel(v.nom().isEmpty() ? "Sans nom" : v.nom()), BorderLayout.WEST);
            p.add(new JLabel(v.taille() + " octets"), BorderLayout.EAST);
            p.setBackground(selected ? new Color(184, 207, 229) : Color.WHITE);
            p.setOpaque(true);
            return p;
        }
    }
}
