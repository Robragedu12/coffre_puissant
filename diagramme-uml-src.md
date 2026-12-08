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
            +cheminUsers()
            +creerUtilisateur(login, secretAuth)
            +lireUtilisateurs()
            -ecrireUtilisateurs(users)
        }
    }

    namespace reseau {
        class ClientReseau {
            -socket : SSLSocket
            -login : String
            -motDePasse : char[]
            -cleNoms : SecretKey
            +ClientReseau(ip, port)
            +inscrire(login, mdp)
            +authentifier(login, mdp)
            +envoyer(fichier)
            +lister()
            +lire(id)
            +quota()
            +supprimer(id)
            +close()
        }
        class FichierDistant {
            <<record imbriqué dans ClientReseau>>
            +nom : String
            +id : String
            +taille : long
        }
        class Quota {
            <<record imbriqué dans ClientReseau>>
            +utilise : long
            +total : long
        }
        class Serveur {
            -FICHIER_JOURNAL : Path
            -MAX_CLIENTS : int
            -DELAI_AVANT_AUTH_MS : int
            -DELAI_SESSION_MS : int
            -MAX_ECHECS_AUTH : int
            +main(args)
            +lancerServeur(port, ip)
            +getIPv4(partialName)
            -traiterClient(client)
            -traiterCommande(cmd, login, in, out)
            -authentifier(login, secret)
            -journaliser(message)
        }
        class Stockage {
            +racine() : Path
            +nomValide(nomChiffreBase64) : boolean
            +sauvegarderFichier(utilisateur, nomChiffreBase64, donneesChiffrees) : String
            +lireFichier(utilisateur, idStockage) : byte[]
            +listerFichiers(utilisateur) : List<String>
            +supprimerFichier(utilisateur, idStockage) : boolean
            +quotaOctets() : long
            +octetsUtilises(utilisateur) : long
            -dossier(utilisateur) : Path
            -fichier(dossierUser, idStockage) : Path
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

    CoffreFortUI ..> ClientReseau : ouvre une connexion
    CoffreFortUI ..> GestionnaireFichiers : ouvre la session
    GestionnaireFichiers --> ClientReseau : utilise la session
    GestionnaireFichiers ..> FichierDistant : affiche
    ClientReseau ..> Quota : retourne le quota
    ClientReseau --> LecteurTrame : lit les réponses
    ClientReseau ..> Trame : échange les trames
    ClientReseau ..> TlsUtil : établit TLS
    ClientReseau ..> CryptoCoffre : chiffre et déchiffre
    ClientReseau ..> MotDePasse : valide et dérive le secret

    Serveur --> LecteurTrame : lit les requêtes
    Serveur ..> Trame : échange les trames
    Serveur ..> TlsUtil : configure le socket TLS
    Serveur ..> SignIn : crée les comptes
    Serveur ..> MotDePasse : valide les identifiants
    Serveur ..> Stockage : traite fichiers et quota

    Login ..> SignIn : charge les comptes
    Login ..> MotDePasse : vérifie les secrets
    SignIn ..> MotDePasse : valide et hache
    Stockage ..> MotDePasse : valide les identifiants

```
