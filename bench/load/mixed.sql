\set id random(1, 1000000)
\set b random(1, 10)
SELECT abalance FROM pgbench_accounts WHERE aid IN (:id, :id + 1, :id + 2, :id + 3);
SELECT bid, bbalance
  FROM pgbench_branches
 WHERE bid = :b
 ORDER BY bid;
SELECT g FROM generate_series(1, 20000) g ORDER BY g DESC LIMIT 1;
UPDATE pgbench_tellers SET tbalance = tbalance + 1 WHERE tid = :b AND 'x' = 'x';
