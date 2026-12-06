# rsatest — comprendre les paramètres RSA

J’ai adapté ce projet pour rendre le code plus facile à lire : noms de variables simples, commentaires en français et explications des étapes importantes. Les lettres `p`, `q`, `n`, `d` et `e` restent celles utilisées en mathématiques.

Ce projet est une adaptation de **rsatool**, créé par Joerie de Gram. L’auteur et la licence d’origine sont conservés.

## À quoi sert le programme ?

Le script calcule les paramètres d’une clé RSA à partir de données déjà connues :

- `p` et `q` : les deux nombres premiers ;
- `n` et `d` : le module et l’exposant privé ;
- `n` et `dp` : le module et un exposant privé réduit.

Il affiche les résultats et peut enregistrer une clé privée au format PEM ou DER (PKCS#1). Il ne retrouve pas une clé privée à partir du seul module public `n`.

## Installation

Dans le dossier du projet, avec Python 3 :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
python -m pip install -r requis.txt .
```

Les dépendances `gmpy2` (calcul sur les grands entiers) et `pyasn1` (encodage ASN.1) sont déclarées dans `setup.py`.

## Utilisation

Afficher l’aide :

```powershell
.\.venv\Scripts\python.exe rsatool.py --help
```

Calculer une clé avec deux nombres premiers et enregistrer le résultat :

```powershell
.\.venv\Scripts\python.exe rsatool.py -p 61 -q 53 -e 17 -o exemple.pem
```

Retrouver les facteurs à partir de `n` et `d` :

```powershell
.\.venv\Scripts\python.exe rsatool.py -n 3233 -d 2753 -e 17 -o exemple.pem
```

Utiliser l’exposant réduit `dp` et afficher les paramètres CRT :

```powershell
.\.venv\Scripts\python.exe rsatool.py -n 3233 --dp 53 -e 17 -v -o exemple.pem
```

Exporter en binaire DER :

```powershell
.\.venv\Scripts\python.exe rsatool.py -p 61 -q 53 -e 17 -f DER -o exemple.der
```

Ces petits nombres servent uniquement à comprendre les calculs. Les clés exportées ne sont pas chiffrées et les paramètres privés sont affichés dans le terminal.

## Comprendre comment RSA fonctionne

RSA utilise deux clés liées par un calcul mathématique :

- La **clé publique** peut être partagée. Elle permet ici de chiffrer un message.
- La **clé privée** reste secrète. Elle permet de retrouver le message.

```text
Message de départ
       |
       | Chiffrement avec la clé publique du destinataire
       v
Message chiffré
       |
       | Déchiffrement avec la clé privée du destinataire
       v
Message de départ retrouvé
```

### 1. Comprendre les lettres

| Lettre | Signification |
|---|---|
| `p`, `q` | Deux nombres premiers distincts, gardés secrets |
| `n` | Leur produit : `p × q` |
| `phi` | Pour ces deux nombres premiers : `(p - 1) × (q - 1)` |
| `e` | L’exposant public |
| `d` | L’exposant privé |
| `m` | Le message représenté par un entier entre `0` et `n - 1` |
| `c` | Le message chiffré, lui aussi représenté par un entier |

Un nombre premier a exactement deux diviseurs positifs : 1 et lui-même. Par exemple, 7 est premier ; 9 ne l’est pas, car il est divisible par 3.

Le symbole `%` en Python signifie « reste de la division ». Par exemple, `17 % 5 = 2`, car `17 = 3 × 5 + 2`. En mathématiques, on parle de calcul **modulo** 5.

### 2. Construire les clés avec un petit exemple

On choisit deux nombres premiers :

```text
p = 61                 q = 53
   \                     /
    +---------+---------+
              |
              v
       n = 61 × 53 = 3233
              |
              v
 phi = (61 - 1) × (53 - 1)
     = 60 × 52 = 3120
```

On prend `e = 17`. Il faut que `e` et `phi` n’aient aucun diviseur commun autre que 1 : on dit qu’ils sont premiers entre eux.

On cherche ensuite `d` pour que `(e × d) % phi = 1`. C’est ce que fait `gmpy2.invert(e, phi)` dans le code.

Ici, `d = 2753`, car :

```text
17 × 2753 = 46801
46801 = 15 × 3120 + 1
                       ^
                       reste égal à 1
```

On obtient donc :

```text
Clé publique : (n = 3233, e = 17)   --> à partager
Exposant privé : d = 2753          --> à garder secret
```

Pour le calcul de déchiffrement, on utilise `n` et `d`. Le fichier de clé privée exporté contient aussi les autres paramètres, notamment `p` et `q`.

### 3. Chiffrer un message

Pour comprendre le calcul, prenons directement le nombre `m = 65` comme message.

La formule est `c = m**e % n`, où `**` signifie « puissance » en Python.

```text
Message : 65
     |
     | c = 65 puissance 17, modulo 3233
     v
Message chiffré : 2790
```

En Python, `pow(65, 17, 3233)` calcule ce résultat sans construire d’abord toute la puissance.

### 4. Déchiffrer le message

On utilise cette fois l’exposant privé `d` : `m = c**d % n`.

```text
Message chiffré : 2790
     |
     | m = 2790 puissance 2753, modulo 3233
     v
Message retrouvé : 65
```

On peut vérifier les deux opérations avec Python, sans bibliothèque supplémentaire :

```python
message = 65
message_chiffre = pow(message, 17, 3233)
message_retrouve = pow(message_chiffre, 2753, 3233)

print(message_chiffre)   # 2790
print(message_retrouve)  # 65
```

### 5. Pourquoi retrouve-t-on le message ?

Les exposants `e` et `d` sont choisis ensemble : leur produit vaut `1 + k × phi` pour un entier `k`. Dans notre exemple, `k = 15`.

Chiffrer puis déchiffrer revient donc à calculer `m**(e*d) % n`. Pour un message premier avec `n`, le théorème d’Euler donne `m**phi % n = 1`. Les blocs de puissance `phi` se ramènent alors à 1 et il reste `m`.

Le résultat fonctionne aussi pour les autres messages entre `0` et `n - 1` : on peut le démontrer en faisant le calcul séparément modulo `p` et modulo `q`, puis en utilisant le théorème des restes chinois.

### 6. Où intervient ce script ?

Le script prépare les paramètres et le fichier de clé. Il n’effectue pas lui-même le chiffrement ou le déchiffrement d’un message.

```text
Données que l’on connaît déjà
              |
       +------+------+----------------+
       |             |                |
     p et q        n et d          n et dp
       |             |                |
       |       Retrouver p et q  Retrouver p et q
       |             |                |
       +-------------+----------------+
                     |
                     v
          Calculer les paramètres RSA
                     |
                     v
          Afficher les résultats
                     |
                     v
          Exporter la clé en PEM / DER
```

Dans le chemin `(n, d)`, le programme exploite la relation entre `e` et `d`, essaie des bases, puis cherche un facteur de `n` avec un PGCD. Le PGCD est le plus grand diviseur commun à deux nombres. Une fois un facteur trouvé, une division donne l’autre.

Dans le chemin `(n, dp)`, il utilise un exposant privé réduit, par exemple `dp = d % (p - 1)`, pour chercher un facteur avec un autre calcul de PGCD. Ces deux chemins nécessitent donc une information privée supplémentaire, pas seulement la clé publique.

Les paramètres supplémentaires servent à accélérer les opérations privées grâce au théorème des restes chinois :

```text
dP   = d % (p - 1)        = 53
dQ   = d % (q - 1)        = 49
qInv = inverse de q mod p = 38
```

DER est un format binaire structuré. PEM représente ces données en base64 entre deux en-têtes. Le base64 est un encodage : il ne protège pas le secret de la clé.

### 7. Cet exemple et une utilisation réelle

Les petits nombres permettent de suivre les calculs à la main. Avec eux, retrouver `p` et `q` à partir de `n` est facile. RSA utilise en pratique de grands nombres premiers : multiplier `p` par `q` reste facile, mais retrouver les facteurs d’un grand module correctement construit est difficile.

Les formules ci-dessus présentent le RSA mathématique sans protection supplémentaire. Pour chiffrer réellement, on utilise une bibliothèque cryptographique et un schéma adapté comme RSA-OAEP. Un texte ne se chiffre pas simplement caractère par caractère avec cette formule. Les applications utilisent généralement RSA pour protéger une clé symétrique, puis cette clé pour chiffrer les données.
