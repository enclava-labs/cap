-- Apps that were given the ingress listener accepting the PROXY protocol
-- (TENANT_INGRESS_PROXY_PROTOCOL_FROM). An app without a row never had it, so
-- an installation without the setting reads nothing extra from the cluster.
-- No foreign key: the row is written while the apply holds the app row.
CREATE TABLE app_proxy_listeners (
    app_id UUID PRIMARY KEY
);
