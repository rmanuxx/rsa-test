#!/usr/bin/env python3
import argparse
import base64
import random
import sys
import textwrap

import gmpy2

from pyasn1.codec.der import encoder
from pyasn1.type.univ import Sequence, Integer

PEM_TEMPLATE = (
    '-----BEGIN RSA PRIVATE KEY-----\n'
    '%s\n'
    '-----END RSA PRIVATE KEY-----\n'
)

# Exposant public utilisé par défaut dans les calculs RSA.
DEFAULT_EXP = 65537


def factor_modulus(n, d, e):
    """Retrouve p et q à partir du module n et des exposants d et e.

    Référence de l'algorithme : Handbook of Applied Cryptography,
    section 8.2.2, page 287 (http://www.cacr.math.uwaterloo.ca/hac/).
    """
    # On écrit e*d - 1 sous la forme 2**nb_deux * reste_impair, avec reste_impair impair.
    reste_impair = e * d - 1
    nb_deux = 0

    if d <= 1 or e <= 1:
        raise ValueError("d, e can't be <=1")

    if 17 != gmpy2.powmod(17, e * d, n):
        raise ValueError("n, d, e don't match")

    while True:
        quotient, reste = divmod(reste_impair, 2)

        if reste != 0:
            break

        nb_deux += 1
        reste_impair = quotient

    trouve = False

    # On cherche une racine carrée de 1 différente de 1 et de -1 modulo n.
    essais = 0
    while not trouve:
        essais += 1
        if essais >= 1000:
            raise ValueError("Factorization/d: no success after 1000 tries")
        etape = 1
        base = random.randint(1, n - 1)

        while etape <= nb_deux and not trouve:
            racine = pow(base, pow(2, etape - 1, n) * reste_impair, n)
            carre = pow(base, pow(2, etape, n) * reste_impair, n)

            trouve = racine != 1 and racine != (-1 % n) and carre == 1

            etape += 1

    # Le PGCD permet de retrouver un facteur ; la division donne l’autre.
    p = gmpy2.gcd(racine - 1, n)
    q = n // p

    return p, q


def factor_dp(n, dp, e):
    """Retrouve les facteurs à partir de n, e et de l’exposant réduit dp."""
    # Algorithme : https://eprint.iacr.org/2020/1506.pdf, page 9.
    # On essaie plusieurs bases jusqu’à obtenir un facteur par le PGCD.
    p = 1
    base_test = 2
    while p == 1:
        base = gmpy2.mpz(base_test)
        difference = gmpy2.powmod(base, e * dp - 1, n) - 1
        p = gmpy2.gcd(difference, n)
        base_test += 1
        if base_test > 100:
            raise ValueError("Factorization/dp: no success after 100 tries")
    q = n // p
    if p * q != n:
        raise ValueError("Factorization with dp failed")
    return p, q


class RSA:
    """Calcule les paramètres RSA et exporte une clé privée PKCS#1."""

    def __init__(self, p=None, q=None, n=None, d=None, dp=None, e=DEFAULT_EXP):
        """
        Initialise la clé avec (p, q), (n, d) ou (n, dp).
        Les lettres p, q, n, d et e suivent la notation mathématique RSA.
        """

        self.e = e

        if p and q:
            assert gmpy2.is_prime(p), 'p is not prime'
            assert gmpy2.is_prime(q), 'q is not prime'

            self.p = p
            self.q = q
        elif n and d:
            self.p, self.q = factor_modulus(n, d, e)
        elif n and dp:
            self.p, self.q = factor_dp(n, dp, e)
        else:
            raise ValueError('Either (p, q) or (n, d) must be provided')

        self._calc_values()

    def _calc_values(self):
        """Calcule le module, l’exposant privé et les paramètres CRT."""
        self.n = self.p * self.q

        if self.p != self.q:
            phi_n = (self.p - 1) * (self.q - 1)
        else:
            phi_n = (self.p ** 2) - self.p

        # d est l’inverse de e modulo phi(n) : e*d ≡ 1 mod phi(n).
        self.d = gmpy2.invert(self.e, phi_n)

        # Paramètres du théorème des restes chinois (CRT), utilisés par RSA.
        self.dP = self.d % (self.p - 1)
        self.dQ = self.d % (self.q - 1)
        self.qInv = gmpy2.invert(self.q, self.p)

    def to_pem(self):
        """
        Renvoie la clé privée en PEM : DER encodé en base64 avec des en-têtes.
        """
        cle_base64 = base64.b64encode(self.to_der()).decode()
        texte_pem = "\n".join(textwrap.wrap(cle_base64, 64))
        return (PEM_TEMPLATE % texte_pem).encode()

    def to_der(self):
        """
        Renvoie la clé privée au format binaire DER compatible avec OpenSSL.
        """
        sequence = Sequence()

        # L’ordre des neuf entiers est imposé par le format PKCS#1.
        for position, valeur in enumerate(
            [0, self.n, self.e, self.d, self.p, self.q, self.dP, self.dQ, self.qInv]
        ):
            sequence.setComponentByPosition(position, Integer(valeur))

        return encoder.encode(sequence)

    def dump(self, verbose):
        parametres = ['n', 'e', 'd', 'p', 'q']

        if verbose:
            parametres += ['dP', 'dQ', 'qInv']

        for valeur_test in parametres:
            self._dumpvar(valeur_test)

    def _dumpvar(self, nom):
        valeur = getattr(self, nom)

        def decouper(s, n):
            return '\n'.join([s[i:i + n] for i in range(0, len(s), n)])

        if len(str(valeur)) <= 40:
            print('%s = %d (%#x)\n' % (nom, valeur, valeur))
        else:
            print('%s =' % nom)
            print(decouper('%x' % valeur, 80) + '\n')


# Cette partie s’exécute uniquement quand on lance le script directement.
if __name__ == '__main__':
    analyseur = argparse.ArgumentParser()

    analyseur.add_argument('-n', type=lambda valeur: int(valeur, 0),
                        help='modulus. format : int or 0xhex')
    analyseur.add_argument('-p', type=lambda valeur: int(valeur, 0),
                        help='first prime number. format : int or 0xhex')
    analyseur.add_argument('-q', type=lambda valeur: int(valeur, 0),
                        help='second prime number. format : int or 0xhex')
    analyseur.add_argument('-d', type=lambda valeur: int(valeur, 0),
                        help='private exponent. format : int or 0xhex')
    analyseur.add_argument('-e', type=lambda valeur: int(valeur, 0),
                        help='public exponent (default: %d). format : int or 0xhex' %
                        DEFAULT_EXP, default=DEFAULT_EXP)
    analyseur.add_argument('--dp', type=lambda valeur: int(valeur, 0),
                        help='d (mod p-1) or d (mod q-1) : int or 0xhex')
    analyseur.add_argument('-o', '--output', help='output filename')
    analyseur.add_argument('-f', '--format', choices=['DER', 'PEM'], default='PEM',
                        help='output format (DER, PEM) (default: PEM)')
    analyseur.add_argument('-v', '--verbose', action='store_true', default=False,
                        help='also display CRT-RSA representation')

    options = analyseur.parse_args()

    if options.p and options.q:
        print('Using (p, q) to calculate RSA parameters\n')
        cle_rsa = RSA(p=options.p, q=options.q, e=options.e)
    elif options.n and options.d:
        print('Using (n, d) to calculate RSA parameters\n')
        cle_rsa = RSA(n=options.n, d=options.d, e=options.e)
    elif options.n and options.dp:
        print('Using (n, dp) to calculate RSA parameters\n')
        cle_rsa = RSA(n=options.n, dp=options.dp, e=options.e)
    else:
        analyseur.print_help()
        analyseur.error('Either (p, q), (n, d) or (n, dp) needs to be specified')

    if options.format == 'DER' and not options.output:
        analyseur.error('Output filename (-o) required for DER output')

    cle_rsa.dump(options.verbose)

    if options.format == 'PEM':
        donnees = cle_rsa.to_pem()
    elif options.format == 'DER':
        donnees = cle_rsa.to_der()

    if options.output:
        print('Saving %s as %s' % (options.format, options.output))

        # Le contexte with ferme le fichier même si l’écriture échoue.
        with open(options.output, 'wb') as fichier:
            fichier.write(donnees)
    else:
        sys.stdout.buffer.write(donnees)
