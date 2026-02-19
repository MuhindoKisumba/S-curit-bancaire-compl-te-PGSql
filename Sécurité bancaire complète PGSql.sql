
-- MODELE SECURITE BANCAIRE POSTGRESQL
-- Roles + Permissions + RLS + Protection Audit
-- =====================================================

-- 1 Création des rôles

CREATE ROLE db_admin NOLOGIN;

CREATE ROLE app_user LOGIN PASSWORD 'motdepassefort';
CREATE ROLE auditeur LOGIN PASSWORD 'motdepassefort';
CREATE ROLE soc_service LOGIN PASSWORD 'motdepassefort';
CREATE ROLE security_officer LOGIN PASSWORD 'motdepassefort';


-- 2 Sécurisation du schéma

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO db_admin;


-- 3 Permissions Table ARTICLE

REVOKE ALL ON article FROM PUBLIC;
GRANT SELECT ON article TO app_user;
GRANT SELECT ON article TO auditeur;


-- 4 Permissions Table VENTE

REVOKE ALL ON vente FROM PUBLIC;
GRANT INSERT ON vente TO app_user;
GRANT SELECT ON vente TO auditeur;
REVOKE UPDATE, DELETE ON vente FROM app_user;


-- 5 Permissions Table JOURNAL_FRAUDE (table sensible)

REVOKE ALL ON journal_fraude FROM PUBLIC;

GRANT SELECT ON journal_fraude TO auditeur;
GRANT SELECT ON journal_fraude TO soc_service;

REVOKE INSERT, UPDATE, DELETE ON journal_fraude FROM app_user;
REVOKE UPDATE, DELETE ON journal_fraude FROM auditeur;
REVOKE UPDATE, DELETE ON journal_fraude FROM soc_service;


-- 6 Sécurisation Fonction Trigger

ALTER FUNCTION verifier_prix_vente_banque()
OWNER TO db_admin;

REVOKE ALL ON FUNCTION verifier_prix_vente_banque() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION verifier_prix_vente_banque() TO app_user;


-- 7 Activation Row Level Security

ALTER TABLE journal_fraude ENABLE ROW LEVEL SECURITY;

CREATE POLICY lecture_auditeur
ON journal_fraude
FOR SELECT
TO auditeur
USING (niveau_risque IN ('MEDIUM', 'HIGH'));

CREATE POLICY lecture_soc
ON journal_fraude
FOR SELECT
TO soc_service
USING (niveau_risque = 'HIGH');


-- 8 Blocage suppression journal (Audit immuable)

CREATE OR REPLACE FUNCTION bloquer_delete_fraude()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Suppression interdite (conformite bancaire)';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER no_delete_fraude
BEFORE DELETE ON journal_fraude
FOR EACH ROW
EXECUTE FUNCTION bloquer_delete_fraude();


-- 9 Sécurisation séquences (important en banque)

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO app_user;


-- 10 (Optionnel mais recommandé) Désactiver privilèges implicites futurs

ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;


-- FIN CONFIGURATION SECURITE BANCAIRE
-- =====================================================
