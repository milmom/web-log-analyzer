from analyzer import parse_line, count_404s, flag_ips, find_suspicious, get_user_agent, find_scanners, find_404_bursts

def test_parse_line():
  assert parse_line('198.51.100.7 - - [02/Dec/2026:09:14:02 -0600] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"') == ('198.51.100.7', '/', 200)

def test_count_404s():
  assert count_404s('sample_access.log') == {'203.0.113.50': 6, '192.0.2.44': 2, '198.51.100.7': 1}

def test_flag_ips():
  assert flag_ips({'1.1.1.1': 3, '2.2.2.2': 2, '3.3.3.3': 3}, 3) == ['1.1.1.1', '3.3.3.3']

def test_find_suspicious():
  assert find_suspicious('sample_access.log', ['/wp-admin', '/.env', '../']) == [('192.0.2.44', '/wp-admin/'), ('192.0.2.44', '/.env'), ('192.0.2.44', '/../../etc/passwd')] 

def test_get_user_agent():
  assert get_user_agent('198.51.100.7 - - [02/Dec/2026:09:14:02 -0600] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"') == 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'

def test_find_scanners():
  assert find_scanners('sample_access.log', ['sqlmap', 'nikto']) == [('198.51.100.23', 'sqlmap/1.7.2#stable (https://sqlmap.org)'), ('198.51.100.23', 'sqlmap/1.7.2#stable (https://sqlmap.org)'), ('203.0.113.99', 'Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)')]

def test_find_404_bursts():
  assert find_404_bursts('sample_access.log', 3, 10) == ['203.0.113.50']

def test_find_404_bursts_exact_limit():
  assert find_404_bursts('sample_access.log', 6, 5) == ['203.0.113.50']

def test_find_404_bursts_too_tight():
  assert find_404_bursts('sample_access.log', 6, 4) == []
