# FINAREA sur Vercel

Ce dossier contient tout FINAREA : la page (`public/index.html`), le serveur (`api/`, `lib/`) et sa configuration.

Une fois en ligne :
- chaque utilisateur crée son compte une seule fois ;
- il se connecte ensuite depuis n'importe quel ordinateur, tablette ou téléphone avec le même identifiant et le même mot de passe ;
- le serveur vérifie les identifiants dans une base de données centrale (Neon) ;
- « Mot de passe oublié ? » envoie un e-mail avec un lien valable 1 heure.

## 1. Mettre le dossier en ligne
**Avec GitHub (recommandé)** : créez un dépôt, envoyez-y ce dossier, puis sur vercel.com choisissez *Add New → Project → Import* sur ce dépôt.
Gardez le réglage *Framework : Other* et ne changez rien d'autre (tout est dans `vercel.json`).

**Sans GitHub** : installez Node.js, puis lancez `npx vercel deploy --prod` depuis ce dossier.

Si FINAREA est déjà un projet Vercel, déployez ce dossier **sur ce même projet**, pour garder la même adresse.

## 2. Ajouter la base de données (une fois)
Dans le projet Vercel, ouvrez l'onglet **Storage**, cliquez sur **Create Database** et choisissez **Neon (Postgres)**. Reliez la base au projet.
Vercel ajoute seul la variable `DATABASE_URL`. Les tables sont créées automatiquement au premier accès.

## 3. Configurer l'envoi des e-mails (Mot de passe oublié)
1. Créez un compte sur **resend.com**. Ajoutez-y votre domaine (exemple : `finarea.com`) et validez les enregistrements DNS indiqués.
2. Créez une clé API.
3. Dans Vercel, allez dans *Settings → Environment Variables* et ajoutez :

| Variable | Exemple |
|---|---|
| `RESEND_API_KEY` | `re_xxxxxxxx` |
| `MAIL_FROM` | `FINAREA <noreply@finarea.com>` |
| `APP_URL` | `https://votre-adresse-finarea.com` |

Redéployez ensuite le projet (*Deployments → Redeploy*).

Sans ces variables, FINAREA fonctionne normalement. La page « Mot de passe oublié » indique alors que l'envoi d'e-mails n'est pas configuré, et l'administrateur réinitialise les accès depuis Personnel.

## 4. Récupérer les comptes existants (une seule fois, dans cet ordre)
Vos comptes actuels sont dans le navigateur de l'ordinateur où ils ont été créés.
1. Après la mise en ligne, ouvrez FINAREA **d'abord sur cet ordinateur**, à la même adresse qu'avant.
2. Les comptes et les données sont transférés automatiquement sur le serveur. Rien n'est effacé de l'ordinateur.
3. Connectez-vous ensuite depuis n'importe quel appareil avec vos identifiants habituels.

## Sécurité
- **Mots de passe** : seule une empreinte PBKDF2-SHA256 (600 000 itérations) est enregistrée. Le mot de passe n'est jamais stocké, ni sur le serveur ni dans le navigateur.
- **Session** : cookie `HttpOnly`, `Secure`, `SameSite=Lax`. Le serveur ne garde qu'une empreinte du jeton. Sans « Se souvenir de moi », la session dure 12 h glissantes et s'arrête à la fermeture du navigateur. Avec, elle dure la durée choisie par l'administrateur (1, 7 ou 30 jours).
- **Tentatives** : après 5 essais incorrects, l'identifiant est bloqué temporairement, avec un délai qui double à chaque blocage. Après 10 échecs, le compte est bloqué.
- **Accès aux données** : sans session valide, le serveur ne renvoie aucune donnée, pas même la liste des comptes.
- **Lien de réinitialisation** : à usage unique, valable 1 heure. Il ferme toutes les sessions ouvertes du compte.
- **Données de chaque entreprise** : chiffrées dans le navigateur (AES-256) avant d'arriver sur le serveur.

## Limites
- **Taille des fichiers** : 4 Mo au plus par pièce jointe (limite des fonctions Vercel).
- **Sauvegardes** : Neon conserve un historique permettant de restaurer la base à une date antérieure (voir l'offre Neon choisie). FINAREA garde aussi l'historique des versions du document des comptes (table `history`).

## Hors Vercel
Le même dossier fonctionne sur un serveur classique avec PostgreSQL :
```
npm install
DATABASE_URL=postgres://... node server-node.js
```
