from analyzer, import parse_line

def test_parse_line():
  assert parse_line(198.51.100.7 - - [02/Dec/2026:09:14:02 -0600] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") == ("'198.51.100.7', 'HTTP/1.1', 5120")
