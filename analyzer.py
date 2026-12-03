def parse_line(line):
  parts = line.split()
  ip = parts[0] 
  path = parts[6] 
  status = int(parts[8])
  return ip, path, status

def count_404s(path):
  counts = {}
  with open(path, 'r') as f:
    for line in f:
      ip, url, status = parse_line(line)
      if status == 404:
        if ip in flagged:
          flagged[ip] += 1
        else:
          flagged[ip] = 1
  return counts
        
  def flag_ips(counts, threshold):
    flagged = []
    for ip in counts:
      if counts[ip] >= threshold:
        flagged.append(i)
    return flagged
        
      
      
    
  
