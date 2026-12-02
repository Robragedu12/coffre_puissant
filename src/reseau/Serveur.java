package reseau;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;

public class Serveur {
    public static void lancerServeur(int port) {
        try {
            String ip = AdresseServeurAuto.getIPv4("Intel");
            if (ip == null) ip = "127.0.0.1";
            InetAddress adr = InetAddress.getByName(ip);

            try (ServerSocket s = new ServerSocket(port, 10, adr)) {
                System.out.println("[Serveur] Démarré sur " + ip + ":" + port);

                while (true) {
                    // On accepte le client, mais on gère ses erreurs de flux de manière isolée
                    try (Socket c = s.accept();
                         BufferedReader entree = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8));
                         PrintWriter sortie = new PrintWriter(new OutputStreamWriter(c.getOutputStream(), StandardCharsets.UTF_8), true)) {
                        
                        System.out.println("[Serveur] Nouveau client connecté : " + c.getRemoteSocketAddress());
                        
                        String commande;
                        while ((commande = entree.readLine()) != null) {
                            // Sécurité pour éviter un plantage si le flux se coupe malicieusement
                            String login = entree.readLine();
                            if (login == null) break;

                            if ("ENVOYER".equals(commande)) {
                                String nomFichier = entree.readLine();
                                String fichierCrypteBase64 = entree.readLine();
                                if (fichierCrypteBase64 == null) break;
                                
                                byte[] donneesChiffrees = Base64.getDecoder().decode(fichierCrypteBase64);
                                
                                long tailleMax = 20; // 20 octets
                                if (donneesChiffrees.length > tailleMax) {
                                    System.err.println("[Serveur] Refusé : Fichier trop gros de la part de " + login);
                                    sortie.println("ERREUR : Le fichier dépasse la limite de 20 octets.");
                                    continue; // On continue la boucle avec ce client sans couper le serveur
                                }
                                
                                String idStockage = Stockage.sauvegarderFichier(login, nomFichier, donneesChiffrees);
                                System.out.println("[Serveur] Fichier chiffré stocké pour '" + login + "' -> " + idStockage);
                                sortie.println(idStockage);

                            } else if ("LIST".equals(commande)) {
                                List<String> fichiers_bruts = Stockage.listerFichiers(login);
                                List<String> fichiersValides = fichiers_bruts.stream()
                                        .filter(ligne -> ligne != null && !ligne.trim().isEmpty() && ligne.split(";").length == 3)
                                        .collect(Collectors.toList());
                                
                                sortie.println(fichiersValides.size());
                                for (String ligne : fichiersValides) {
                                    sortie.println(ligne);
                                }

                            } else if ("LIRE".equals(commande)) {
                                String idStockage = entree.readLine();
                                try {
                                    byte[] donneesChiffrees = Stockage.lireFichier(login, idStockage);
                                    sortie.println("OK");
                                    String base64String = Base64.getEncoder().encodeToString(donneesChiffrees);
                                    sortie.println(base64String);
                                    System.out.println("[Serveur] Fichier envoyé à '" + login + "' -> " + idStockage);
                                } catch (IOException e) {
                                    sortie.println("ERREUR : " + e.getMessage());
                                }
                                
                            } else if ("SUPPRIMER".equals(commande)) {
                                String idStockage = entree.readLine();
                                try {
                                    boolean reussite = Stockage.supprimerFichier(login, idStockage);
                                    if (reussite) {
                                        System.out.println("[Serveur] Fichier supprimé pour '" + login + "' -> " + idStockage);
                                        sortie.println("OK");
                                    } else {
                                        sortie.println("ERREUR : Fichier introuvable sur le serveur.");
                                    }
                                } catch (IOException e) {
                                    sortie.println("ERREUR : " + e.getMessage());
                                }

                            } else if ("QUITTER".equals(commande)) {
                                System.out.println("[Serveur] Déconnexion demandée par '" + login + "'.");
                                sortie.println("BYE");
                                break;
                            }
                        }
                    } catch (Exception e) {
                        System.out.println("[Serveur] Fin de communication ou déconnexion du client : " + e.getMessage());
                    }
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
