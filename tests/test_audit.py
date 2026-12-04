import unittest
from src import cyberlab


class TestAuditCyberLab(unittest.TestCase):
    """Tests d'audit non destructifs pour démontrer les 4 vulnérabilités relevées."""

    def setUp(self):
        # Réinitialise la session globale avant chaque test si elle existe
        if hasattr(cyberlab, "SESSION"):
            cyberlab.SESSION["utilisateur"] = None
            cyberlab.SESSION["role"] = None

    # 1. SESSION : Session globale partagée entre les utilisateurs
    def test_01_session_globale_partagee(self):
        """
        Vérifie qu'aucun état global partagé (SESSION) ne permet à un utilisateur
        d'écraser la session d'un autre ou d'hériter de ses droits.
        """
        # Alice (ADMIN) s'authentifie
        self.assertTrue(cyberlab.authentifier("alice", "DEMO-ALICE-001"))

        # Bob (LECTEUR) s'authentifie ensuite
        self.assertTrue(cyberlab.authentifier("bob", "DEMO-BOB-002"))

        # Vérifie que la session globale n'existe pas comme état partagé mutable
        self.assertFalse(
            hasattr(cyberlab, "SESSION"),
            "Vulnérabilité confirmée : SESSION est un dictionnaire global partagé "
            "entre les utilisateurs (la connexion de Bob a écrasé celle d'Alice)."
        )

    # 2. autoriser_action() : Une action inconnue ou non autorisée est acceptée
    def test_02_autoriser_action_inconnue_ou_interdite(self):
        """
        Vérifie le principe de refus par défaut : un LECTEUR ne doit pas pouvoir
        supprimer un dossier ni exécuter une action inconnue.
        """
        self.assertTrue(cyberlab.authentifier("bob", "DEMO-BOB-002"))  # Rôle : LECTEUR

        # Un LECTEUR n'a que le droit 'lire', pas 'supprimer'
        self.assertFalse(
            cyberlab.autoriser_action("supprimer"),
            "Vulnérabilité confirmée : un LECTEUR est autorisé à 'supprimer'."
        )

        # Une action inconnue doit toujours être refusée
        self.assertFalse(
            cyberlab.autoriser_action("action_inexistante"),
            "Vulnérabilité confirmée : une action inconnue est autorisée par défaut."
        )

    # 3. autoriser_si_service_actif() : Accès autorisé en cas de panne (fail-open)
    def test_03_autoriser_si_service_en_panne(self):
        """
        Vérifie le principe fail-closed : une erreur du service d'autorisation
        ne doit jamais accorder l'accès.
        """
        resultat = cyberlab.autoriser_si_service_actif("panne-demo")
        self.assertFalse(
            resultat,
            "Vulnérabilité confirmée : une panne du service (TimeoutError) retourne True."
        )

    # 4. journaliser() : Argument mutable par défaut (logs=[])
    def test_04_journaliser_argument_mutable(self):
        """
        Vérifie que deux appels indépendants à journaliser() ne mélangent pas
        leurs journaux.
        """
        logs_appel_1 = cyberlab.journaliser("Action utilisateur A")
        logs_appel_2 = cyberlab.journaliser("Action utilisateur B")

        self.assertIsNot(
            logs_appel_1,
            logs_appel_2,
            "Vulnérabilité confirmée : les deux appels partagent la même liste en mémoire."
        )
        self.assertEqual(
            logs_appel_2,
            ["Action utilisateur B"],
            "Vulnérabilité confirmée : le journal du 2e appel contient les données du 1er."
        )


if __name__ == "__main__":
    unittest.main()