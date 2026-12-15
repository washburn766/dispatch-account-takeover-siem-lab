-- Project 3 SIEM lab: searches 2 and 4 repeated in SQL (SQLite)
-- Lone Star Freight Lines (fictional). Data: lsfl_dispatch_auth.csv
--
-- How to run (from this folder):
--   sqlite3 lsfl.db
--   .read sql-searches.sql
-- Or in DB Browser for SQLite: File > Import > Table from CSV file
-- (table name: dispatch_auth, first row = column names), then run the
-- two queries below in the Execute SQL tab.

.mode csv
.import lsfl_dispatch_auth.csv dispatch_auth
.mode table

-- Search 2: failed logins by source address and user
-- SPL: index=main event=login status=failure | stats count by src_ip user | sort -count
SELECT src_ip,
       user,
       COUNT(*) AS count
FROM dispatch_auth
WHERE event = 'login'
  AND status = 'failure'
GROUP BY src_ip, user
ORDER BY count DESC, src_ip, user;

-- Search 4: accounts where repeated failures turned into a success
-- SPL: index=main event=login | stats count(eval(status="failure")) as fails
--      count(eval(status="success")) as successes values(src_ip) as ips by user
--      | where fails>=10 AND successes>=1
SELECT user,
       SUM(status = 'failure') AS fails,
       SUM(status = 'success') AS successes,
       GROUP_CONCAT(DISTINCT src_ip) AS ips
FROM dispatch_auth
WHERE event = 'login'
GROUP BY user
HAVING fails >= 10 AND successes >= 1;
