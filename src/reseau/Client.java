package reseau;

import java.io.*;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.crypto.*;
import java.security.*;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;

public class Client {

    // Note : Le trousseau est perdu si le serveur est fermer
    private static final Map<String, Key> trousseauLocal = new HashMap<>();

    public static void demarrerSessionInteractive(int port, String IP) {
        Scanner scanner = new Scanner(System.in);

        System.out.print("Entrez votre login : ");
        String login = scanner.nextLine().trim();

        boolean continuer = true;
        while (continuer) {
            System.out.println("\n=== COFFRE-FORT DE " + login.toUpperCase() + " ===");
            System.out.println("1. Envoyer un fichier ( Maximum 20 octet )");
            System.out.println("2. Lister mes fichiers (list)");
            System.out.println("3. Lire et déchiffrer un fichier");
            System.out.println("4. Supprimer un fichier");
            System.out.println("5. Quitter");
            System.out.print("Votre choix : ");
            String choix = scanner.nextLine().trim();

            switch (choix) {
                case "1":
                    System.out.print("Chemin du fichier à envoyer (ex: mon_test.txt) : ");
                    String cheminFichier = scanner.nextLine().trim();
                    envoyerFichier(port, IP, login, cheminFichier);
                    break;

                case "2":
                    listerFichiers(port, IP, login);
                    break;

                case "3":
                    System.out.print("ID du fichier à lire : ");
                    String idStockage = scanner.nextLine().trim();
                    lireFichier(port, IP, login, idStockage);
                    break;
                   
                case "4":
                	System.out.print("ID du fichier à supprimer : ");
                	String idStockage2 = scanner.nextLine().trim();
                	supprimerFichier(port, IP, login, idStockage2);
                	break;
                	
                case "5":
                    quitterSession(port, IP, login);
                    continuer = false;
                    System.out.println("Déconnexion.");
                    break;

                default:
                    System.out.println("Choix invalide.");
            }
        }
    }

    private static void envoyerFichier(int port, String IP, String login, String cheminFichier) {
        try {
            Path path = Paths.get(cheminFichier);
            if (!Files.exists(path)) {
                System.err.println("Erreur : fichier introuvable.");
                return;
            }
            
            long limiteTaille = 50 * 1000 * 1000;
            if (Files.size(path) > limiteTaille) {
                System.err.println("Erreur : Le fichier dépasse la limite autorisée de 50 Mo.");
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
            
            try (Socket s = new Socket(InetAddress.getByName(IP), port);
                 BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                 PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

                sortie.println("ENVOYER");
                sortie.println(login);
                sortie.println(nomOriginal);
                sortie.println(fichierCrypteBase64);
                
                String reponse = entree.readLine();
                if (reponse == null || reponse.startsWith("ERREUR")) {
                    System.err.println("Échec du serveur lors du stockage : " + reponse);
                } else {
                    String idStockage = reponse;
                    trousseauLocal.put(idStockage, key);
                    System.out.println("Succès ! Fichier chiffré et stocké sous l'ID : " + idStockage);
                    System.out.println("-> Métadonnées mises à jour et clé sauvegardée localement.");
                }
            }
        } catch (Exception e) {
            System.err.println("Erreur lors de l'envoi : " + e.getMessage());
        }
    }
    
    private static void listerFichiers(int port, String IP, String login) {
        try (Socket s = new Socket(InetAddress.getByName(IP), port);
             BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

            sortie.println("LIST");
            sortie.println(login);

            String reponseLigne = entree.readLine();
            if (reponseLigne == null) return;

            int nbFichiers = Integer.parseInt(reponseLigne);
            System.out.println("\n--- VOS FICHIERS SUR LE SERVEUR (" + nbFichiers + ") ---");

            if (nbFichiers == 0) {
                System.out.println("Aucun fichier enregistré.");
            } else {
                for (int i = 0; i < nbFichiers; i++) {
                    String ligne = entree.readLine();
                    String[] parts = ligne.split(";");
                    if (parts.length == 3) {
                        String nom = parts[0];
                        String id = parts[1];
                        String taille = parts[2];

                        String statutCle = trousseauLocal.containsKey(id) ? "[Clé disponible]" : "[Clé absente]";
                        System.out.println("- " + nom + " (" + taille + " octets) | ID: " + id + " " + statutCle);
                    }
                }
            }
            System.out.println("------------------------------------------");

        } catch (Exception e) {
            System.err.println("Erreur lors de la récupération de la liste : " + e.getMessage());
        }
    }
    
    private static void supprimerFichier(int port, String IP, String login, String idStockage) {
        try (Socket s = new Socket(InetAddress.getByName(IP), port);
             BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

            sortie.println("SUPPRIMER");
            sortie.println(login);
            sortie.println(idStockage);

            String statut = entree.readLine();
            if ("OK".equals(statut)) {
                System.out.println("Succès : Le fichier avec l'ID '" + idStockage + "' a été supprimé du serveur.");
                if (trousseauLocal.remove(idStockage) != null) {
                    System.out.println("-> Clé de déchiffrement correspondante supprimée du trousseau local.");
                }
            } else {
                System.err.println("Échec du serveur : " + statut);
            }

        } catch (Exception e) {
            System.err.println("Erreur réseau lors de la suppression : " + e.getMessage());
        }
    }

    private static void lireFichier(int port, String IP, String login, String idStockage) {
        Key key = trousseauLocal.get(idStockage);
        if (key == null) {
            System.err.println("Erreur : vous ne possédez pas la clé locale pour cet ID.");
            return;
        }

        try (Socket s = new Socket(InetAddress.getByName(IP), port);
             BufferedReader entree = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {

            sortie.println("LIRE");
            sortie.println(login);
            sortie.println(idStockage);

            String statut = entree.readLine();
            if (!"OK".equals(statut)) {
                System.err.println("Erreur du serveur : " + statut);
                return;
            }

            String contenuCrypteBase64 = entree.readLine();
            if (contenuCrypteBase64 == null) {
                System.err.println("Erreur : Aucun contenu reçu.");
                return;
            }

            byte[] donneesChiffrees = Base64.getDecoder().decode(contenuCrypteBase64);
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.DECRYPT_MODE, key);
            byte[] donneesDechiffrees = cipher.doFinal(donneesChiffrees);

            String contenuTexte = new String(donneesDechiffrees, StandardCharsets.UTF_8);
            System.out.println("\n--- CONTENU DECHIFFRE ---");
            System.out.println(contenuTexte);
            System.out.println("-------------------------");

        } catch (Exception e) {
            System.err.println("Erreur lors de la lecture/déchiffrement : " + e.getMessage());
        }
    }

    private static void quitterSession(int port, String IP, String login) {
        try (Socket s = new Socket(InetAddress.getByName(IP), port);
             PrintWriter sortie = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8), true)) {
            
            sortie.println("QUITTER");
            sortie.println(login);
            
        } catch (Exception e) {
            // Ignoré
        }
    }
}
