package reseau;

import java.net.*;
import java.util.*;

/** Recherche des adresses réseau des interfaces disponibles. */
public class AdresseServeurAuto {

    /**
     * Cherche la première adresse IPv4 d'une interface dont le nom contient
     * le texte fourni.
     *
     * @param partialName texte à rechercher dans le nom de l'interface
     * @return adresse IPv4, ou null si aucune interface ne correspond
     * @throws SocketException si le système ne peut pas énumérer les interfaces
     */
    public static String getIPv4(String partialName) throws SocketException {
        Enumeration<NetworkInterface> nets = NetworkInterface.getNetworkInterfaces();
        for (NetworkInterface netint : Collections.list(nets)) {
            if (netint.getDisplayName().contains(partialName)) {
                for (InetAddress inetAddress : Collections.list(netint.getInetAddresses())) {
                    if (inetAddress instanceof Inet4Address) {
                        return inetAddress.getHostAddress();
                    }
                }
            }
        }
        return null;
    }
}
