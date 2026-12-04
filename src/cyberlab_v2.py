
from collections import Counter
from pathlib import Path
from urllib.parse import unquote_plus
from contextvars import ContextVar
import hashlib
import hmac
import ipaddress
import math
import re


# ==========================================
# 1. DONNEES DE L'APPLICATION
# ==========================================

UTILISATEURS = {
    "alice": {"jeton": "DEMO-ALICE-001", "role": "ADMIN"},
    "bob": {"jeton": "DEMO-BOB-002", "role": "LECTEUR"},
}

PERMISSIONS = {
    "ADMIN": {"lire": True, "supprimer": True},
    "ANALYSTE": {"lire": True, "analyser": True},
    "LECTEUR": {"lire": True},
}

DOSSIERS = {
    "D-001": {
        "titre": "Exercice de test",
        "contenu": "Donnée fictive A"
    },
    "D-002": {
        "titre": "Autre exercice",
        "contenu": "Donnée fictive B"
    },
}

# Session indépendante par contexte d'exécution
SESSION = ContextVar("session_cyberlab", default=None)


# ==========================================
# 2. AUTHENTIFICATION
# ==========================================

def authentifier(nom: str, jeton: str) -> bool:

    # Réinitialiser la session avant chaque tentative
    SESSION.set(None)

    if not isinstance(nom, str) or not isinstance(jeton, str):
        return False

    if not nom or not jeton:
        return False

    utilisateur = UTILISATEURS.get(nom)

    if utilisateur is None:
        return False

    jeton_attendu = utilisateur["jeton"]

    if hmac.compare_digest(
        jeton.encode("utf-8"),
        jeton_attendu.encode("utf-8")
    ):
        SESSION.set((nom, utilisateur["role"]))
        return True

    return False


def deconnecter() -> None:
    """Supprimer la session du contexte courant."""
    SESSION.set(None)


# ==========================================
# 3. AUTORISATION
# ==========================================

def autoriser_action(action: str) -> bool:

    if not isinstance(action, str) or not action:
        return False

    session = SESSION.get()

    if session is None:
        return False

    nom, role = session

    if role not in PERMISSIONS:
        return False

    droits = PERMISSIONS[role]

    # Refus par défaut pour toute action inconnue
    return droits.get(action, False) is True


# ==========================================
# 4. CONSULTATION DES DOSSIERS
# ==========================================

def consulter_dossier(identifiant: str) -> dict:

    try:
        if not isinstance(identifiant, str):
            return {"statut": "refus"}

        if not autoriser_action("lire"):
            return {"statut": "refus"}

        dossier = DOSSIERS.get(identifiant)

        if dossier is None:
            return {"statut": "introuvable"}

        return {
            "statut": "ok",
            "dossier": dossier.copy()
        }

    except Exception:
        return {"statut": "erreur"}


# ==========================================
# 5. SERVICE DE STATUT SIMULE
# ==========================================

def service_statut_simule(nom: str) -> str:
    """Service fictif : aucun accès à une base réelle."""

    if nom == "panne-demo":
        raise TimeoutError("Panne simulée du service CyberLab")

    if nom in UTILISATEURS:
        return "ACTIF"

    return "INCONNU"


def autoriser_si_service_actif(nom: str) -> bool:

    try:
        if not isinstance(nom, str) or not nom:
            return False

        return service_statut_simule(nom) == "ACTIF"

    except Exception:
        # Fail Closed : refus en cas d'erreur
        return False


# ==========================================
# 6. JOURNALISATION
# ==========================================

def journaliser(
    message: str,
    logs: list[str] | None = None
) -> list[str]:

    if not isinstance(message, str):
        raise ValueError("Message invalide.")

    if len(message) > 1000:
        raise ValueError("Message trop long.")

    if logs is None:
        logs = []

    if not isinstance(logs, list):
        raise TypeError("Le journal doit être une liste.")

    logs.append(message)
    return logs


# ==========================================
# 7. FRAGMENTATION DU TEXTE
# ==========================================

def fragmenter(texte: str, taille: int) -> list[str]:

    if not isinstance(texte, str):
        raise TypeError("Le texte doit être une chaîne.")

    if len(texte) > 100000:
        raise ValueError("Texte trop volumineux.")

    if type(taille) is not int or taille <= 0 or taille > 10000:
        raise ValueError("Taille invalide.")

    return [
        texte[index:index + taille]
        for index in range(0, len(texte), taille)
    ]


# ==========================================
# 8. GESTION DU QUOTA
# ==========================================

class Quota:

    def __init__(self, solde: float = 10.0):

        if (
            isinstance(solde, bool)
            or not isinstance(solde, (int, float))
            or not math.isfinite(solde)
            or solde < 0
        ):
            raise ValueError("Solde initial invalide.")

        self.solde = float(solde)

    def retirer(self, montant: float) -> None:

        if (
            isinstance(montant, bool)
            or not isinstance(montant, (int, float))
            or not math.isfinite(montant)
            or montant <= 0
        ):
            raise ValueError("Montant invalide.")

        if montant > self.solde:
            raise ValueError("Solde insuffisant.")

        self.solde -= montant


# ==========================================
# 9. VERIFICATION DU JETON
# ==========================================

def verifier_jeton(nom: str, jeton_saisi: str) -> bool:

    if not isinstance(nom, str) or not isinstance(jeton_saisi, str):
        return False

    utilisateur = UTILISATEURS.get(nom)

    if utilisateur is None:
        return False

    jeton_attendu = utilisateur.get("jeton")

    return hmac.compare_digest(
        jeton_saisi.encode("utf-8"),
        jeton_attendu.encode("utf-8")
    )


# ==========================================
# 10. EMPREINTE SHA-256
# ==========================================

def sha256_fichier(chemin: Path) -> str:

    if not isinstance(chemin, Path):
        raise TypeError("Le chemin doit être un objet Path.")

    if not chemin.exists() or not chemin.is_file():
        raise FileNotFoundError("Fichier introuvable.")

    empreinte = hashlib.sha256()

    with chemin.open("rb") as fichier:
        for bloc in iter(lambda: fichier.read(1024 * 1024), b""):
            empreinte.update(bloc)

    return empreinte.hexdigest()


# ==========================================
# 11. ANALYSE DES JOURNAUX
# ==========================================

MOTIFS_SUSPECTS = (
    re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
    re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE),
)


def extraire_ip(ligne: str) -> str | None:

    if not isinstance(ligne, str):
        return None

    colonnes = ligne.split(maxsplit=1)

    if not colonnes:
        return None

    try:
        return str(ipaddress.ip_address(colonnes[0]))

    except ValueError:
        return None


def analyser_journal(chemin: Path) -> tuple[Counter, int]:

    if not isinstance(chemin, Path):
        raise TypeError("Chemin invalide.")

    if not chemin.exists() or not chemin.is_file():
        raise FileNotFoundError("Journal introuvable.")

    compteurs = Counter()
    lignes_sans_ip = 0

    with chemin.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as fichier:

        for ligne in fichier:

            if len(ligne) > 10000:
                continue

            ligne_normalisee = unquote_plus(ligne).upper()

            if not any(
                motif.search(ligne_normalisee)
                for motif in MOTIFS_SUSPECTS
            ):
                continue

            ip = extraire_ip(ligne)

            if ip is None:
                lignes_sans_ip += 1
            else:
                compteurs[ip] += 1

    return compteurs, lignes_sans_ip


# ==========================================
# 12. CLASSIFICATION DES REPONSES SIMULEES
# ==========================================

def classer_reponse_simulee(reponse: str) -> str:

    if not isinstance(reponse, str):
        return "Réponse inconnue."

    if reponse == "SYN_ACK":
        return "Le service semble répondre."

    if reponse == "RST_ACK":
        return "Le port semble fermé."

    if reponse in {"TIMEOUT", "ICMP_UNREACHABLE"}:
        return "Résultat indéterminé."

    return "Réponse inconnue."
