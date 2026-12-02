package IHM;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.*;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class GestionnaireFichiers extends JFrame {
    
    private final String serveurIp;
    private final int serveurPort;
    private final String login;
    
    private final Map<String, Key> trousseauLocal = new HashMap<>();
    private final DefaultListModel<String[]> modele = new DefaultListModel<>();
    private final JList<String[]> liste = new JList<>(modele);

    public GestionnaireFichiers(String idUtilisateur, String ip, int port) {
        super("Gestionnaire de fichiers sécurisé");
        this.login = idUtilisateur;
        this.serveurIp = ip;
        this.serveurPort = port;
        
        setDefaultCloseOperation(EXIT_ON_CLOSE);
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

        Dimension dimBouton = new Dimension(100, 55);
        btnAjouter.setPreferredSize(dimBouton);
        btnObtenir.setPreferredSize(dimBouton);
        btnSupprimer.setPreferredSize(dimBouton);

        boutons.add(btnAjouter);
        boutons.add(btnObtenir);
        boutons.add(btnSupprimer);
        contenu.add(boutons, BorderLayout.SOUTH);

        btnAjouter.addActionListener(e -> actionAjouter());
        btnObtenir.addActionListener(e -> actionObtenir());
        btnSupprimer.addActionListener(e -> actionSupprimer());

        pack();
        setMinimumSize(getSize());
        setLocationRelativeTo(null);

        rafraichirListe();
    }

    private void actionAjouter() {
        JFileChooser fileChooser = new JFileChooser();
        int resultat = fileChooser.showOpenDialog(this);
        if (resultat != JFileChooser.APPROVE_OPTION) return;

        File fichierSelectionne = fileChooser.getSelectedFile();
        Path path = fichierSelectionne.toPath();

        new Thread(() -> {
            try {
                if (Files.size(path) > 20) {
                    SwingUtilities.invokeLater(() -> 
                        JOptionPane.showMessageDialog(this, "Erreur : Le fichier dépasse la limite autorisée (20 octets).", "Erreur taille", JOptionPane.ERROR_MESSAGE)
                    );
                    return;
                }

                byte[] data = Files.readAllBytes(path);
                String nomOriginal = path.getFileName().toString();

                KeyGenerator kg = KeyGenerator.getInstance("AES");
                kg.init(128);
                Key key = kg.generateKey();

                Cipher cipher = Cipher.getInstance("AES");
                cipher.init(Cipher.ENCRYPT_MODE, key);
                String fichierCrypteBase64 = Base64.getEncoder().encodeToString(cipher.doFinal(data));

                try (Socket s = new Socket(InetAddress.getByName(serveurIp), serveurPort);
                     BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                     PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

                    sortie.println("ENVOYER");
                    sortie.println(login);
                    sortie.println(nomOriginal);
                    sortie.println(fichierCrypteBase64);

                    String reponse = entree.readLine();
                    if (reponse == null || reponse.startsWith("ERREUR")) {
                        SwingUtilities.invokeLater(() -> 
                            JOptionPane.showMessageDialog(this, "Échec du stockage : " + reponse, "Erreur Serveur", JOptionPane.ERROR_MESSAGE)
                        );
                    } else {
                        String idStockage = reponse;
                        trousseauLocal.put(idStockage, key);
                        
                        SwingUtilities.invokeLater(() -> {
                            JOptionPane.showMessageDialog(this, "Fichier envoyé avec succès !\nID : " + idStockage);
                            rafraichirListe(); 
                        });
                    }
                }
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> 
                    JOptionPane.showMessageDialog(this, "Erreur lors de l'envoi : " + ex.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE)
                );
            }
        }).start();
    }


    /**
     * Action 2 : Récupérer et déchiffrer le fichier sélectionné (Asynchrone)
     */
    private void actionObtenir() {
        int index = liste.getSelectedIndex();
        if (index == -1 || liste.getSelectedValue() == null) {
            JOptionPane.showMessageDialog(this, "Veuillez sélectionner un fichier dans la liste.", "Sélection requise", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String[] fichierInfo = liste.getSelectedValue();
        String nomFichier = fichierInfo[0];
        String idStockage = fichierInfo[2];

        Key key = trousseauLocal.get(idStockage);
        if (key == null) {
            JOptionPane.showMessageDialog(this, "Erreur : Vous ne possédez pas la clé de déchiffrement locale pour cet ID.", "Clé manquante", JOptionPane.ERROR_MESSAGE);
            return;
        }

        new Thread(() -> {
            try (Socket s = new Socket(InetAddress.getByName(serveurIp), serveurPort);
                 BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                 PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

                sortie.println("LIRE");
                sortie.println(login);
                sortie.println(idStockage);

                String statut = entree.readLine();
                if (!"OK".equals(statut)) {
                    SwingUtilities.invokeLater(() -> 
                        JOptionPane.showMessageDialog(this, "Erreur serveur : " + statut, "Erreur", JOptionPane.ERROR_MESSAGE)
                    );
                    return;
                }

                String contenuCrypteBase64 = entree.readLine();
                if (contenuCrypteBase64 == null) {
                    SwingUtilities.invokeLater(() -> 
                        JOptionPane.showMessageDialog(this, "Le contenu reçu est vu.", "Erreur", JOptionPane.ERROR_MESSAGE)
                    );
                    return;
                }

                // Déchiffrement AES
                byte[] donneesChiffrees = Base64.getDecoder().decode(contenuCrypteBase64);
                Cipher cipher = Cipher.getInstance("AES");
                cipher.init(Cipher.DECRYPT_MODE, key);
                byte[] donneesDechiffrees = cipher.doFinal(donneesChiffrees);
                String contenuTexte = new String(donneesDechiffrees, StandardCharsets.UTF_8);

                // Affichage graphique synchrone
                SwingUtilities.invokeLater(() -> {
                    JTextArea textArea = new JTextArea(10, 30);
                    textArea.setText(contenuTexte);
                    textArea.setEditable(false);
                    JOptionPane.showMessageDialog(this, new JScrollPane(textArea), "Contenu déchiffré de : " + nomFichier, JOptionPane.INFORMATION_MESSAGE);
                });

            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> 
                    JOptionPane.showMessageDialog(this, "Erreur lors de la lecture : " + ex.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE)
                );
            }
        }).start();
    }

    /**
     * Action 3 : Supprimer le fichier sélectionné sur le serveur (Asynchrone)
     */
    private void actionSupprimer() {
        int index = liste.getSelectedIndex();
        if (index == -1 || liste.getSelectedValue() == null) {
            JOptionPane.showMessageDialog(this, "Veuillez sélectionner un fichier à supprimer.", "Sélection requise", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String[] fichierInfo = liste.getSelectedValue();
        String idStockage = fichierInfo[2];

        int confirmation = JOptionPane.showConfirmDialog(this, "Voulez-vous vraiment supprimer ce fichier du serveur ?", "Confirmation", JOptionPane.YES_NO_OPTION);
        if (confirmation != JOptionPane.YES_OPTION) return;

        new Thread(() -> {
            try (Socket s = new Socket(InetAddress.getByName(serveurIp), serveurPort);
                 BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                 PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

                sortie.println("SUPPRIMER");
                sortie.println(login);
                sortie.println(idStockage);

                String statut = entree.readLine();
                if ("OK".equals(statut)) {
                    trousseauLocal.remove(idStockage);
                    
                    // Rafraîchissement graphique de la JList
                    SwingUtilities.invokeLater(() -> {
                        JOptionPane.showMessageDialog(this, "Fichier supprimé avec succès.");
                        rafraichirListe();
                    });
                } else {
                    SwingUtilities.invokeLater(() -> 
                        JOptionPane.showMessageDialog(this, "Échec du serveur : " + statut, "Erreur", JOptionPane.ERROR_MESSAGE)
                    );
                }
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> 
                    JOptionPane.showMessageDialog(this, "Erreur réseau : " + ex.getMessage(), "Erreur", JOptionPane.ERROR_MESSAGE)
                );
            }
        }).start();
    }


    private void rafraichirListe() {
        modele.clear();
        try (Socket s = new Socket(InetAddress.getByName(serveurIp), serveurPort);
             BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

            sortie.println("LIST");
            sortie.println(login);

            String reponseLigne = entree.readLine();
            if (reponseLigne == null) return;

            int nbFichiers = Integer.parseInt(reponseLigne);
            for (int i = 0; i < nbFichiers; i++) {
                String ligne = entree.readLine();
                String[] parts = ligne.split(";");
                if (parts.length == 3) {
                    String nom = parts[0];
                    String id = parts[1];
                    String taille = parts[2] + " octets";
                    modele.addElement(new String[]{nom, taille, id});
                }
            }
        } catch (java.net.ConnectException e) {
            JOptionPane.showMessageDialog(this, 
                "Impossible de se connecter au serveur de stockage à l'adresse " + serveurIp + ":" + serveurPort + ".\n" +
                "Veuillez vérifier que la classe Serveur est bien démarrée.", 
                "Erreur de Connexion", 
                JOptionPane.ERROR_MESSAGE);
        } catch (Exception e) {
            System.err.println("Erreur de rafraîchissement automatique de la liste : " + e.getMessage());
        }
    }

    private static class LigneRenderer implements ListCellRenderer<String[]> {
        @Override
        public Component getListCellRendererComponent(JList<? extends String[]> list, String[] v, int index, boolean selected, boolean focus) {
            JPanel p = new JPanel(new BorderLayout());
            p.setBorder(BorderFactory.createCompoundBorder(
                    new EmptyBorder(2, 4, 2, 4),
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(Color.BLACK, 2, true),
                            new EmptyBorder(3, 10, 3, 10)
                    )
            ));
            p.add(new JLabel(v[0].isEmpty() ? "Sans nom" : v[0]), BorderLayout.WEST);
            p.add(new JLabel(v[1]), BorderLayout.EAST);
            p.setBackground(selected ? new Color(184, 207, 229) : Color.WHITE);
            p.setOpaque(true);
            return p;
        }
    }
}
