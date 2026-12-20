-- Self-hosted licensing.
--
-- On the hosted portal (firewallcerts.com): the licenses it sells and the
-- installs that check in with them.
CREATE TABLE licenses (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer      text NOT NULL,
  contact_email text,
  plan          text NOT NULL DEFAULT 'Self-hosted',
  limits        jsonb NOT NULL DEFAULT '{"firewalls": null, "domains": null, "certificates": null}',
  status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'canceled')),
  paid_through  timestamptz NOT NULL,
  offline       boolean NOT NULL DEFAULT false,
  notes         text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE license_checkins (
  license_id    uuid NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  instance_id   uuid NOT NULL,
  version       text,
  usage         jsonb,
  remote_ip     text,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (license_id, instance_id)
);

-- On a self-hosted install: its one license and the result of its last check-in.
CREATE TABLE license_install (
  id              smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  instance_id     uuid NOT NULL DEFAULT gen_random_uuid(),
  license_text    text,
  last_checkin_at timestamptz,
  last_checkin_ok boolean,
  last_error      text,
  server_status   text,
  server_message  text,
  updated_at      timestamptz NOT NULL DEFAULT now()
);
INSERT INTO license_install (id) VALUES (1);
