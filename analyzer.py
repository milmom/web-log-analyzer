def parse_line(line):
  parts = line.split()
  ip = parts[0] 
  path = parts[6] 
  status = int(parts[8])
  return ip, path, status
  
