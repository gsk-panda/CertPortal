-- Firewall API keys now live on the customer's agent, not in FirewallCerts.
-- api_key_encrypted stays only until an agent takes over a key created before
-- this change (then it is set to NULL). Every firewall connects via an agent;
-- one whose agent was deleted is 'no_agent' until it is re-added from an agent.
ALTER TABLE firewalls ALTER COLUMN api_key_encrypted DROP NOT NULL;
ALTER TABLE firewalls DROP CONSTRAINT IF EXISTS firewalls_status_check;
ALTER TABLE firewalls ADD CONSTRAINT firewalls_status_check
  CHECK (status IN ('unknown','ok','unreachable','auth_failed','no_agent','needs_login'));
UPDATE firewalls SET status = 'no_agent' WHERE agent_id IS NULL;
