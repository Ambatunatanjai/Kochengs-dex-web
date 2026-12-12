-- Bot Manager: identitas instance persisten Kocheng Runner per sesi.
-- Instance yang sama bertahan melewati restart proses di VM yang sama,
-- sehingga panel dapat membedakan reconnect instance lama dari instance
-- baru yang sesungguhnya. Aditif; aman untuk DB lama.

ALTER TABLE bot_agent_tokens ADD COLUMN instance_id TEXT;
