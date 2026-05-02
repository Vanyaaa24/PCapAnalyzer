
import sys
import struct

def main():
    """
    Main function to parse pcap file and analyze TCP connections.
    Reads packet headers and data, extracts TCP connection info,
    and prints statistics about connections.
    """

    ###############
    #-GLOBAL HEADER-------------------------------------
 
    filename = sys.argv[1]
    with open(filename, 'rb') as f:
        
        global_header = f.read(24)
        if len(global_header)<24:
            raise ValueError("File too short to be a valid pcap file")
        

        # try little endian to read magic num
        magic, version_major,version_minor,thiszone,sigfigs,snaplen,network = \
            struct.unpack('<IHHIIII',global_header)
        
        if magic==0xd4c3b2a1:
            magic,version_major,version_minor,thiszone,sigfigs,snaplen,network=\
            struct.unpack('>IHHIIII',global_header)
            endian='>'
        else:
            endian='<'

           
        #return endian, f

       
       
        # setting start time to null
        # timestamp of 1st packet 
        start_time_intial = None 
        

        total_connections = 0
        # initializing dic to store all TCP conns
        connection_tup ={}
        #-PACKET LOOP------------------------------------------------
        while True:
            packet_header = f.read(16)
            if len(packet_header)<16:
                break

            #EXTRACT TIMESTAMP
            ts_sec,ts_usec,incl_len,orig_len = struct.unpack(endian + 'IIII', packet_header)

            

            if incl_len==0:
                pass
                #print("empty packet")
          
            #READ PACKET DATA
            packet_data = f.read(incl_len)

            """
            extract timestamp
            """
            abs_time_packet1 = ts_sec+(ts_usec *(10**-6) )#absolute time packet 1
            if start_time_intial is None:
                start_time_intial = abs_time_packet1
            relative_time = abs_time_packet1 -start_time_intial

            """
            ethernet and ip 
            """
            # change it to 34
            if len(packet_data)<34: 
                #sinceminimum ethernet is 14 bytes + Ip header is 20bytes
                continue

            dst_mac,src_mac,ethernet_type = struct.unpack('>6s6sH',packet_data[0:14])

            if ethernet_type != 0x800:  #ipv4= 0x800
                continue

            """
            parsing ip header
            """
            # minimum ihl
            ihl = (packet_data[14]&0x0F)*4  

            #protocol field at byte 9 of IP header
            protocol = packet_data[14+9]

            if protocol !=6:
                continue

           
                #extract src and dest ip addresses
            src_ip_buffer1 = struct.unpack('BBBB',packet_data[14+12:14+16])
            dst_ip_buffer2 = struct.unpack('BBBB',packet_data[14+16:14+20])

            src_ip_val= '.'.join(str(b) for b in src_ip_buffer1)
            dst_ip_val = '.'.join(str(b) for b in dst_ip_buffer2)


            # ip totall length ot of ethernet's length is H
            ip_total_len = struct.unpack('>H', packet_data[14+2:14+4])[0]


            """
            tcp_start
            """
            # add condition to check packe is long enpugh 20 bytes
            #-TCP HEADER--------------------------------------------
            tcp_start = 14+ihl #int val

            tcp_src_port,tcp_dst_port = struct.unpack('!HH',packet_data[tcp_start:tcp_start+4])
            seq_num = struct.unpack('!I',packet_data[tcp_start+4:tcp_start+8])[0]
            ack_num = struct.unpack('!I',packet_data[tcp_start+8:tcp_start+12])[0]
            tcp_flags = packet_data[tcp_start+13] 
            fin_val = tcp_flags &0x01
            syn_val = tcp_flags&0x02
            rst_val=tcp_flags&0x04

            window_size = struct.unpack('>H',packet_data[tcp_start+14:tcp_start+16])[0]
            """struct.unpack release tuple as output eg (102, ) therefore i used [0]"""

            # data offset byte 12 upper 4 bits and did the right shift
            tcp_header_len = ((packet_data[tcp_start+12] &0xF0)>>4)*4
            payload_len = ip_total_len - ihl - tcp_header_len

            #-CONNECTION INDENTIFICATION-----------------------------------------

            forward = (src_ip_val,tcp_src_port,dst_ip_val,tcp_dst_port)
            reverse = (dst_ip_val,tcp_dst_port,src_ip_val,tcp_src_port)

            if forward in connection_tup:
                key = forward
            elif reverse in connection_tup:
                key = reverse
            else:
                key = forward

            #intializing new connection entry
            if key not in connection_tup:
                connection_tup[key]={
                    'syn':0,
                    'fin':0,
                    'rst':False,
                    'start_time':None, #avoided 0 to because confusion expected
                    'end_time': None,
                    'duration': 0,
                    'packets': 0,
                    'fwd_packets':0, #src->dst
                    'bwd_packets':0, #dst->src
                    'fwd_bytes':0,
                    'bwd_bytes':0,
                    'window_sizes': [],
                    'connections_established':0,
                    'pre-established':False,  #connection before capture
                    'data_after_fin': False, #data received after FIN
                    'fin_rcvd': False, #FIN seen in this connection
                    #logic for rtt
                    'unpacked_pckts': {}, #unacknowledged packets for RTT
                    'rtt_vals': [], #RTT sample

                }
                #if packet 1 is not syn connection was pre-estbalished
                if not syn_val:
                    connection_tup[key]['pre-established']=True
            #-UPDATE CONN STATE--------------------------------------------
            if syn_val:
                connection_tup[key]['syn']+=1
                if connection_tup[key]['start_time'] is None:
                    connection_tup[key]['start_time'] = relative_time
            if fin_val:
                connection_tup[key]['fin']+=1
                connection_tup[key]['end_time'] = relative_time
                # connection_tup[key]['fin_rcvd']=True
            

            #checking if connections established before capture 
            
            connection_tup[key]['packets']+=1
             
            #conditions to check if data arrived after FIN
            if connection_tup[key]['fin_rcvd'] and payload_len >0:
                connection_tup[key]['data_after_fin'] =True

            if fin_val:
                connection_tup[key]['fin_rcvd']=True
           
            if src_ip_val ==key[0]:
                connection_tup[key]['fwd_packets']+=1
                connection_tup[key]['fwd_bytes']+=payload_len
            else:
                connection_tup[key]['bwd_packets']+=1
                connection_tup[key]['bwd_bytes']+=payload_len
            connection_tup[key]['window_sizes'].append(window_size)
           
           # total_connections = len(connection_tup)
           #-RTT CALCULATION----------------------------------------------------
            if payload_len>0:
                expected_ack = seq_num+payload_len
                if expected_ack not in connection_tup[key]['unpacked_pckts']:
                    connection_tup[key]['unpacked_pckts'][expected_ack] = relative_time
            
            total_connections = len(connection_tup)
            
            if src_ip_val!=key[0]:
                if ack_num in connection_tup[key]['unpacked_pckts']:
                    send_time = connection_tup[key]['unpacked_pckts'][ack_num]
                    rtt = relative_time -send_time
                    if rtt>0:
                        connection_tup[key]['rtt_vals'].append(rtt)
                    del connection_tup[key]['unpacked_pckts'][ack_num]

            if rst_val:
                connection_tup[key]['rst']=True
                connection_tup[key]['unpacked_pckts'].clear() #clear unacked packets on reset
                # connection_tup[key]['end_time'] = relative_time
            

       #-OUTPUT----------------------------------------------------------
        print("A) Total number of connections: ",total_connections)
        print("--------------------------------------------------")
        print("B) Connections' details :\n")
        conn_num = 1
        complete_connections=0


        """
        part c vars

        """
        reset_conns =0
        preEstablished = 0
        open_count = 0

        durations = []
        packet_counts = []
        window_size_list =[]
        all_rtt_vals =[]
        for key,conn in connection_tup.items():
            
            src_ip_val, tcp_src_port,dst_ip_val,tcp_dst_port = key


            print(f"Connection {conn_num}:")
            print(f"Source Address: ", src_ip_val)
            print(f"Destination Address: ", dst_ip_val)
            print(f"Source Port: ",tcp_src_port)
            print(f"Destination Port: ", tcp_dst_port)

            #STATUS
            if conn['rst']:
                state = f"S{conn['syn']}F{conn['fin']}/R"
                reset_conns+=1
            else:
                state = f"S{conn['syn']}F{conn['fin']}"
            print("Status:", state)
        

            
            if conn['fin'] == 0:
                open_count += 1

            if conn['pre-established']:
                preEstablished+=1
            # filtering complete connections ie syn>=1 and fin >=1
            if conn['syn']>=1 and conn['fin'] >=1:
                complete_connections+=1
                # durations.append(duration)
                packet_counts.append(conn['packets'])
                window_size_list.extend(conn['window_sizes'])
                all_rtt_vals.extend(conn['rtt_vals'])
                if conn['start_time'] is not None and conn['end_time'] is not None:
                    duration = conn['end_time'] - conn['start_time']
                    durations.append(duration)
                else:
                    duration = 0

                print(f"Start Time:", conn['start_time'])
                print(f"End Time:", conn['end_time'])
                print(f"Duration:",duration)
                print(f"Number of packets sent from Source to Destination:", conn['fwd_packets'])
                print(f"Number of packets sent from Destination to Source:", conn['bwd_packets'])
                print(f"Total number of packets:", conn['packets'])
                print(f"Number of bytes data sent from Source to Destination:", conn['fwd_bytes'])
                print(f"Number of bytes data sent from Destination to Source:", conn['bwd_bytes'])
                print(f"Total number of data bytes:",conn['fwd_bytes']+conn['bwd_bytes'])
                print("END")
                
                
                
            print("++++++++++++++++++++++++++++")
            conn_num+=1


        print("C) General")
        print("\n")
        print(f"The total number of complete TCP connections:", complete_connections)
        print(f"The number of reset TCP connections:",reset_conns)
        print(f"The number of TCP connections that were still open when the trace capture ended:", open_count)
        print(f"The number of TCP connections established before the capture started:",preEstablished)

        print("\n")
        print("D) Complete TCP Connections")
        print("\n")
        print(f"Minimum duration: {min(durations)}")
        print(f"Mean duration: {sum(durations)/len(durations)}")
        print(f"Maximum duration: {max(durations)}")
        print()
        print(f"Minimum RTT value: {min(all_rtt_vals)}")
        print(f"Mean RTT value: {sum(all_rtt_vals)/len(all_rtt_vals)}")
        print(f"Maximum RTT value: {max(all_rtt_vals)}")
        print()
        print(f"Minimum number of packets including both send/received: {min(packet_counts)}")
        print(f"Mean number of packets including both send/received: {sum(packet_counts)/len(packet_counts)}")
        print(f"Maximum number of packets including both send/received: {max(packet_counts)}")
        print()
        print(f"Minimum receive window size including both send/received: {min(window_size_list)} bytes")
        print(f"Mean receive window size including both send/received: {sum(window_size_list)/len(window_size_list)}bytes")
        print(f"Maximum receive window size including both send/received: {max(window_size_list)} bytes")





if __name__ == "__main__":
    main()