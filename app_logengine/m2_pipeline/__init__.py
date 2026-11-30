"""Module 2 — pipeline de transformation et programmation fonctionelle.
Une fois les logs sous forme d'itérateurs, appliquez une suite de transformations en chaîne.

1.	Filtrage Intelligent :
o	Utilisez la fonction filter() combinée à des fonctions anonymes 
    lambda pour exclure les requêtes invalides ou nettoyer les entrées vides 
    (filter(None, ...) ou prédicats personnalisés). 

2.	Transformations & Normalisation  :
o	Utilisez la fonction map() pour appliquer une fonction de normalisation 
    (nettoyage des chaînes, conversion de la casse, reformatage des f-strings) 
    sur chaque enregistrement. 

3.	Analyse de Structure :
o	Remplacer les constructions complexes if-elif-else par le 
    Structural Pattern Matching (match-case) pour router 
    les logs selon leur format : 
-   Chaîne brute 
-	Dictionnaire (ex: {'level': 'ERROR', 'code': code}) 
-	Tuples de connexion 

"""
