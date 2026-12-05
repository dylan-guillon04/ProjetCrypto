# ECDSA : réutilisation du nonce

Si deux signatures ECDSA utilisent le même nonce secret $k$, deux équations suffisent pour retrouver $k$, puis la clé privée $d$ :

$$k = (h_1 - h_2)\,(s_1 - s_2)^{-1} \bmod n \qquad d = (s_1 k - h_1)\, r^{-1} \bmod n$$

ECDSA est codé à la main (Python standard uniquement), parce que les bibliothèques ne laissent pas choisir $k$.

## Fichiers

| Fichier | Rôle |
|---|---|
| `courbe.py` | Paramètres de secp256k1, addition, doublement et multiplication scalaire (double-and-add). |
| `ecdsa_simple.py` | `generer_cles()`, `signer(message, d, k)` avec le nonce en paramètre, `verifier(message, signature, Q)`. |
| `attaque_nonce.py` | `retrouver_k`, `retrouver_d` et la démonstration complète. |

## Lancer

Depuis le dossier `ecdsa/` (Python 3.8 ou plus récent, aucune dépendance) :

```ps
python attaque_nonce.py            # la démo : signe deux messages avec le même k, retrouve d, affiche OK
python attaque_nonce.py --pause    # mode présentation : « Entrée » entre chaque étape
python courbe.py           # vérifie la courbe : G sur la courbe, 2·G connu, n·G = infini
python ecdsa_simple.py     # vérifie les signatures : valide acceptée, s / message / clé modifiés rejetés
```

> Démonstration **pédagogique** : la clé est générée par le script, aucune clé réelle n'est utilisée.

## Contre-mesure

Nonces déterministes (**RFC 6979**) : $k$ est calculé à partir de la clé privée et du message, il ne peut donc pas se répéter entre deux messages différents.
