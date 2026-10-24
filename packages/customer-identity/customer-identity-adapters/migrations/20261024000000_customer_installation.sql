CREATE TABLE customer_installation (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    product TEXT NOT NULL CHECK (product = 'customer'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1)
);
INSERT INTO customer_installation (singleton, product, schema_version)
VALUES (TRUE, 'customer', 1);
