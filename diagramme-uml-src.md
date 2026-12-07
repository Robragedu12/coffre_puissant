# Diagramme UML du Projet Coffre fort

```mermaid
classDiagram
    direction TB

    namespace IHM {
        class CoffreFortUI {
            +CoffreFortUI()
            +main(args)
        }
        class GestionnaireFichiers {
            -client : ClientReseau
            -login : String
            +GestionnaireFichiers(client, login)
        }
    }

    namespace auth {
        class Login {
            +initialize(subject, callbackHandler, sharedState, options)
            +login()
            +commit()
            +abort()
            +logout()
        }
        class MotDePasse {
            +loginValide(login)
            +mdpFort(mdp)
            +secretAuthValide(secret)
            +deriverSecretAuth(mdp, login)
            +hasher(secret)
            +verifier(secret, stocke)
            +verifierFactice(secret)
        }
        class SignIn {
            +creerUtilisateur(login, secretAuth)
            +lireUtilisateurs()
        }
    }

    namespace reseau {
        class ClientReseau {
            -socket : SSLSocket
            -login : String
            -motDePasse : char[]
            +ClientReseau(ip, port)
            +inscrire(login, mdp)
            +authentifier(login, mdp)
            +envoyer(fichier)
            +lister()
            +lire(id)
            +supprimer(id)
            +close()
        }
        class FichierDistant {
            <<record imbriqué dans ClientReseau>>
            +nom : String
            +id : String
            +taille : long
        }
        class Serveur {
            +main(args)
            +lancerServeur(port, ip)
            +getIPv4(partialName)
        }
        class Stockage {
            +sauvegarderFichier(utilisateur, nom, donnees)
            +lireFichier(utilisateur, id)
            +listerFichiers(utilisateur)
            +supprimerFichier(utilisateur, id)
        }
        class ErreurStockage {
            <<exception imbriquée dans Stockage>>
        }
        class Trame {
            +ecrire(out, texte)
            +ecrireBase64(out, donnees)
        }
        class LecteurTrame {
            <<classe imbriquée dans Trame>>
            +lireOctets(max)
            +lireLigne(max)
        }
        class TrameTropGrandeException {
            <<exception imbriquée dans Trame>>
        }
        class TlsUtil {
            +serveur(port, adresse)
            +client(hote, port)
        }
        class CryptoCoffre {
            +chiffrer(clair, mdp)
            +dechiffrer(blob, mdp)
            +cleNoms(mdp, login)
            +chiffrerAvecCle(clair, cle)
            +dechiffrerAvecCle(blob, cle)
        }
    }

    class JFrame
    class LoginModule {
        <<interface>>
    }
    class AutoCloseable {
        <<interface>>
    }

    CoffreFortUI --|> JFrame
    GestionnaireFichiers --|> JFrame
    Login ..|> LoginModule
    ClientReseau ..|> AutoCloseable

    CoffreFortUI ..> ClientReseau : ouvre une connexion
    CoffreFortUI ..> GestionnaireFichiers : ouvre la session
    GestionnaireFichiers --> ClientReseau : utilise la session
    GestionnaireFichiers ..> FichierDistant : affiche
    ClientReseau --> LecteurTrame : lit les réponses
    ClientReseau ..> Trame : échange les trames
    ClientReseau ..> TlsUtil : établit TLS
    ClientReseau ..> CryptoCoffre : chiffre et déchiffre
    ClientReseau ..> MotDePasse : valide et dérive le secret

    Serveur --> LecteurTrame : lit les requêtes
    Serveur ..> Trame : échange les trames
    Serveur ..> TlsUtil : ouvre le socket TLS
    Serveur ..> SignIn : crée les comptes
    Serveur ..> MotDePasse : valide les identifiants
    Serveur ..> Stockage : traite les fichiers

    Login ..> SignIn : charge les comptes
    Login ..> MotDePasse : vérifie les secrets
    SignIn ..> MotDePasse : valide et hache
    Stockage ..> MotDePasse : valide les identifiants

```
