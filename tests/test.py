
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src")
)

import cyberlab


class TestCyberLab(unittest.TestCase):

    def setUp(self):
        cyberlab.SESSION["utilisateur"] = None
        cyberlab.SESSION["role"] = None

    def test_authentification_valide(self):
        resultat = cyberlab.authentifier(
            "alice",
            "DEMO-ALICE-001"
        )
        self.assertTrue(resultat)

    def test_authentification_invalide(self):
        resultat = cyberlab.authentifier(
            "alice",
            "FAUX-TOKEN"
        )
        self.assertFalse(resultat)

    def test_consulter_dossier(self):
        cyberlab.authentifier("alice", "DEMO-ALICE-001")
        resultat = cyberlab.consulter_dossier("D-001")
        self.assertEqual(resultat["statut"], "ok")

    def test_dossier_inexistant(self):
        cyberlab.authentifier("alice", "DEMO-ALICE-001")
        resultat = cyberlab.consulter_dossier("D-999")
        self.assertEqual(resultat["statut"], "introuvable")

    def test_fragmenter(self):
        resultat = cyberlab.fragmenter("BONJOUR", 2)
        self.assertEqual(resultat, ["BO", "NJ", "OU", "R"])

    def test_fragmenter_taille_invalide(self):
        with self.assertRaises(ValueError):
            cyberlab.fragmenter("BONJOUR", 0)

    def test_quota_retrait_valide(self):
        quota = cyberlab.Quota(10)
        quota.retirer(3)
        self.assertEqual(quota.solde, 7)

    def test_quota_retrait_superieur(self):
        quota = cyberlab.Quota(10)

        with self.assertRaises(ValueError):
            quota.retirer(15)

    def test_verifier_jeton(self):
        resultat = cyberlab.verifier_jeton(
            "alice",
            "DEMO-ALICE-001"
        )
        self.assertTrue(resultat)


if __name__ == "__main__":
    unittest.main()
