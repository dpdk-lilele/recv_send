#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_mempool.h>
#include <stdio.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <rte_memcpy.h>
#include <rte_arp.h>
#include <rte_timer.h>
#include <string.h>
#include "arpt.h"
#include <rte_ring.h>


#define ETHER_SEND

#define ETHER_ARP

#define ETHER_ICMP

#define ETHER_ARP_REPLY

#define ETHER_ARP_REPLY_TIMER

#define ETHER_ARP_DEBUG

//#define TEST_ARP_REPLY

#define ENABLE_RINGBUFFER

#define ENABLE_MULTHREAD



#ifdef ENABLE_RINGBUFFER

#define RING_SIZE 1024

//在此定义，在main中初始化
struct inout_ring{
	struct rte_ring* in;
	struct rte_ring* out;
};//结构体的末尾有个;

static struct inout_ring * rInst = NULL;
static struct inout_ring* ring_instance(void){
	if (rInst == NULL){
		rInst = rte_malloc("rInst", sizeof(struct inout_ring), 0);
		memset(rInst, 0, sizeof(struct inout_ring));//分配完内存空间后一定要置零
	}
	return rInst;
}
#endif

#ifdef ETHER_ARP_REPLY_TIMER
#define TIMER_RESOLUTION_CYCLES 20000000000ULL // 10ms * 1000 = 10s
static uint8_t arp_reply_mac[RTE_ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
#endif

#ifdef ETHER_ARP
static uint32_t ip_to_32bit(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
	return (a + (b << 8) + (c << 16) + (d << 24));
}

static const uint32_t a = 192;
static const uint32_t b = 168;
static const uint32_t c = 153;
static const uint32_t d = 129;
static uint32_t my_local_ipv4;
#endif

#ifdef ETHER_SEND
static uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];//RTE_ETHER_ADDR_LEN定义在<rte_ether>中，值为6
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];

static uint32_t gSrcIp;
static uint32_t gDstIp;

static uint16_t gSrcPort;
static uint16_t gDstPort;
#endif

const uint16_t  MAX_RX_tx_PKT_NUM = 32;
const uint16_t MBUF_NUM = 4096 -1;
static const struct rte_eth_conf eth_conf_default = {
	.rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN}
};
uint16_t gDpdkportId = 0;
static void conf_start_port(struct rte_mempool* mbuf_pool)
{
	//获取DPDK可用的网卡数量
	//get网卡的基本信息
	//配置网卡的rx和tx数量以及网卡的配置结构体
	//设置网卡的rx_queue队列
	//启动网卡
	
	uint16_t eth_num = rte_eth_dev_count_avail();
	if (eth_num == 0)
	{
		rte_exit(EXIT_FAILURE, "No avail eth\n");
	}

	struct rte_eth_dev_info eth_info;
	rte_eth_dev_info_get(gDpdkportId, &eth_info);

	uint16_t rx_queue_num = 1;
	uint16_t tx_queue_num = 1;
	struct rte_eth_conf	 eth_conf = eth_conf_default;
	rte_eth_dev_configure(gDpdkportId, rx_queue_num, tx_queue_num, &eth_conf);

	rte_eth_rx_queue_setup(gDpdkportId, 0, 128, rte_eth_dev_socket_id(gDpdkportId), NULL, mbuf_pool);

#ifdef ETHER_SEND
	//设置tx_queue队列
	struct rte_eth_txconf tx_conf = eth_info.default_txconf;//将get出的网卡的初始信息的结构体的default_txconf字段赋值给tx的配置结构体
	tx_conf.offloads = eth_conf.rxmode.offloads;//将网卡的配置结构体的rxmode字段中的offloads字段赋值给tx队列配置结构体
	rte_eth_tx_queue_setup(gDpdkportId, 0, 1024, rte_eth_dev_socket_id(gDpdkportId),&tx_conf);//传入tx_queue队列的配置结构体的地址
#endif

	rte_eth_dev_start(gDpdkportId);

}

#ifdef ETHER_SEND
static void my_encode_udp_pkt(uint8_t* msg, uint8_t* data, const uint32_t data_pkt_len)
{
	//1. ether
	struct rte_ether_hdr* ehdr = (struct rte_ether_hdr*)msg;
	rte_memcpy(ehdr->d_addr.addr_bytes, gDstMac, RTE_ETHER_ADDR_LEN);
	rte_memcpy(ehdr->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);
	ehdr -> ether_type = htons(RTE_ETHER_TYPE_IPV4);

	//2. ip
	struct rte_ipv4_hdr* iphdr = (struct rte_ipv4_hdr*)(msg + sizeof(struct rte_ether_hdr));

	iphdr -> version_ihl = 0x45;
	iphdr->type_of_service = 0;
	iphdr->total_length = htons(data_pkt_len - sizeof(struct rte_ether_hdr));
	iphdr->packet_id = 0;
	iphdr->fragment_offset = 0;
	iphdr->time_to_live = 64; // ttl = 64
	iphdr->next_proto_id = IPPROTO_UDP;

	rte_memcpy(&(iphdr -> src_addr), &gSrcIp, sizeof(uint32_t));
	rte_memcpy(&(iphdr -> dst_addr), &gDstIp, sizeof(uint32_t));

	iphdr -> hdr_checksum = 0;
	iphdr -> hdr_checksum = rte_ipv4_cksum(iphdr);//在DPDK中计算ipv4头的cksum的接口rte_ipv4_cksum();
	//3.udp
	struct rte_udp_hdr* udphdr = (struct rte_udp_hdr*)(msg + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
	rte_memcpy(&(udphdr -> src_port), &gSrcPort, sizeof(uint16_t));
	rte_memcpy(&(udphdr -> dst_port), &gDstPort, sizeof(uint16_t));

	uint16_t udplen = data_pkt_len - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv4_hdr);
	udphdr -> dgram_len = htons(udplen);

	rte_memcpy((uint8_t*)(udphdr + 1), data, udplen);

	udphdr -> dgram_cksum = 0;
	udphdr -> dgram_cksum = rte_ipv4_udptcp_cksum(iphdr, udphdr);


//				struct in_addr addr;
//				addr.s_addr = iphdr -> src_addr;
//				printf("-->src: %s:%d , ", inet_ntoa(addr), ntohs(udphdr -> src_port));
//
//				addr.s_addr = iphdr -> dst_addr;
//				printf("dst: %s:%d : %s\n", inet_ntoa(addr), ntohs(udphdr -> dst_port), (char*)(udphdr + 1));


}

static struct rte_mbuf* my_send_udp(struct rte_mempool* mbuf_pool, uint8_t* data, uint16_t my_data_len)
{
	const uint32_t data_pkt_len = 42 + my_data_len;//数据包的长度：以太网的头(14) + IP的头(20) + UDP的头(8) + 数据的长度
	struct rte_mbuf* tx_mbuf = rte_pktmbuf_alloc(mbuf_pool);//DPDK中向内存池申请空间：向内存池申请一个地址，自己用多少自己配置
	tx_mbuf -> pkt_len = data_pkt_len;
	tx_mbuf -> data_len = data_pkt_len;//两个可以设置成一样的


	uint8_t* msg = rte_pktmbuf_mtod(tx_mbuf, uint8_t*);//取出真正数据包存放的地址，在该地址上组装编码一个udp的数据包
	my_encode_udp_pkt(msg, data, data_pkt_len);//组装一个数据包


	return tx_mbuf;
}
#endif


#ifdef ETHER_ARP
static void my_encode_arp_pkt(uint8_t* mgs, uint16_t opcode, uint8_t arp_dMac[RTE_ETHER_ADDR_LEN], uint32_t dip)
{
	//1. ether
	struct rte_ether_hdr* ehdr = (struct rte_ether_hdr*)mgs;
	rte_memcpy(ehdr->d_addr.addr_bytes, arp_dMac, RTE_ETHER_ADDR_LEN);
	rte_memcpy(ehdr->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);
	ehdr -> ether_type = htons(RTE_ETHER_TYPE_ARP);
	//2. arp
	struct rte_arp_hdr* ahdr = (struct rte_arp_hdr*)(ehdr + 1);
	ahdr -> arp_hardware = htons(1);
	ahdr -> arp_protocol = htons(RTE_ETHER_TYPE_IPV4);
	ahdr -> arp_hlen = RTE_ETHER_ADDR_LEN;
	ahdr -> arp_plen = sizeof(uint32_t);
	ahdr -> arp_opcode = htons(opcode);

	rte_memcpy(ahdr -> arp_data.arp_sha.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);
	ahdr -> arp_data.arp_sip = my_local_ipv4;
	if (strncmp((const char*)arp_dMac, (const char*)arp_reply_mac, (size_t)RTE_ETHER_ADDR_LEN) == 0)
	{
		uint8_t mac[RTE_ETHER_ADDR_LEN] = {0x0};
		rte_memcpy(ahdr -> arp_data.arp_tha.addr_bytes, mac, RTE_ETHER_ADDR_LEN);
	}
	else
	{
		rte_memcpy(ahdr -> arp_data.arp_tha.addr_bytes, arp_dMac, RTE_ETHER_ADDR_LEN);
	}
	ahdr -> arp_data.arp_tip = dip;
}

static struct rte_mbuf* my_send_arp(struct rte_mempool* mbuf_pool, uint16_t opcode, uint8_t dMac[RTE_ETHER_ADDR_LEN], uint32_t dip)
{
	uint16_t arplen = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);
	struct rte_mbuf* arp_buf = rte_pktmbuf_alloc(mbuf_pool);
	arp_buf -> pkt_len = arplen;
	arp_buf -> data_len = arplen;
	uint8_t* mgs = rte_pktmbuf_mtod(arp_buf, uint8_t*);
	my_encode_arp_pkt(mgs, opcode, dMac, dip);
	return arp_buf;
}


//打印MAC地址
static void print_mac_address(const struct rte_ether_addr *mac_addr) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac_addr->addr_bytes[0], mac_addr->addr_bytes[1], mac_addr->addr_bytes[2],
           mac_addr->addr_bytes[3], mac_addr->addr_bytes[4], mac_addr->addr_bytes[5]);
}

#endif

#ifdef ETHER_ICMP
static uint16_t my_checksum(uint16_t* addr, int count)
{
	register long sum = 0;
    while (count > 1)  {
           sum += * (unsigned short *) addr++;
           count -= 2;
    }
    if( count > 0 )
           sum += * (unsigned char *) addr;
    while (sum>>16)
           sum = (sum & 0xffff) + (sum >> 16);
    return  ~sum;
}
static void my_encode_icmp_pkt(uint8_t* mgs, uint8_t* dmac, uint32_t sip, uint32_t dip, uint16_t id, uint16_t snum)
{
	//1. ether
	struct rte_ether_hdr* ehdr = (struct rte_ether_hdr*)mgs;
	rte_memcpy(ehdr->d_addr.addr_bytes, dmac, RTE_ETHER_ADDR_LEN);
	rte_memcpy(ehdr->s_addr.addr_bytes, gSrcMac, RTE_ETHER_ADDR_LEN);
	ehdr -> ether_type = htons(RTE_ETHER_TYPE_IPV4);

	//2. ip
	struct rte_ipv4_hdr* iphdr = (struct rte_ipv4_hdr*)(mgs + sizeof(struct rte_ether_hdr));

	iphdr -> version_ihl = 0x45;
	iphdr->type_of_service = 0;
	iphdr->total_length = htons(sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr));
	iphdr->packet_id = 0;
	iphdr->fragment_offset = 0;
	iphdr->time_to_live = 64; // ttl = 64
	iphdr->next_proto_id = IPPROTO_ICMP;

	rte_memcpy(&(iphdr -> src_addr), &sip, sizeof(uint32_t));
	rte_memcpy(&(iphdr -> dst_addr), &dip, sizeof(uint32_t));

	iphdr -> hdr_checksum = 0;
	iphdr -> hdr_checksum = rte_ipv4_cksum(iphdr);//在DPDK中计算ipv4头的cksum的接口rte_ipv4_cksum();

	//3. icmp
	struct rte_icmp_hdr* icmphdr = (struct rte_icmp_hdr*)(mgs + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr));
	icmphdr -> icmp_type = RTE_IP_ICMP_ECHO_REPLY;
	icmphdr -> icmp_code = 0;
	icmphdr -> icmp_ident = id;
	icmphdr -> icmp_seq_nb = snum;
	icmphdr -> icmp_cksum = my_checksum((uint16_t*)icmphdr, sizeof(struct rte_icmp_hdr));//icmp头（uint16_t*）类型，头的大小

}

static struct rte_mbuf* my_send_icmp(struct rte_mempool* mbuf_pool, uint8_t* dmac, uint32_t sip, uint32_t dip, uint16_t id, uint16_t snum)
{
	uint16_t my_icmp_pkt_len = sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_icmp_hdr);
	struct rte_mbuf* icmp_buf = rte_pktmbuf_alloc(mbuf_pool);
	icmp_buf -> pkt_len = my_icmp_pkt_len;
	icmp_buf -> data_len = my_icmp_pkt_len;
	uint8_t* mgs = rte_pktmbuf_mtod(icmp_buf, uint8_t*);

	my_encode_icmp_pkt(mgs, dmac, sip, dip, id, snum);

	return icmp_buf;
}

#endif

#ifdef  ETHER_ARP_REPLY_TIMER
static void my_arp_timer_cb(__attribute__((unused)) struct rte_timer *tim, void *arg)
{
	struct inout_ring* ring = ring_instance();
	struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;

	int i = 0;
	for (i = 1; i < 255; i++)
	{
		uint32_t dip = ip_to_32bit(a, b, c, i);

//		struct in_addr addr;
//		addr.s_addr = dip;
//		printf("arp ---> src: %s \n", inet_ntoa(addr));

		uint8_t* dmac = my_get_dst_macaddr(dip);
		struct rte_mbuf* arp_reply_buf = NULL;
		if (dmac == NULL)
		{
			arp_reply_buf = my_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, arp_reply_mac, dip);
		}else
		{
			arp_reply_buf = my_send_arp(mbuf_pool, RTE_ARP_OP_REQUEST, dmac, dip);
		}

#ifdef TEST_ARP_REPLY
						struct in_addr addr;
						struct rte_ether_hdr* t_ehdr = rte_pktmbuf_mtod(arp_reply_buf, struct rte_ether_hdr*);
						printf("arp --> ether: ");
						print_mac_address(&t_ehdr -> s_addr);
						printf(" ");
						print_mac_address(&t_ehdr -> d_addr);

						struct rte_arp_hdr* t_ahdr = rte_pktmbuf_mtod_offset(arp_reply_buf, struct rte_arp_hdr*, sizeof(struct rte_ether_hdr));
						addr.s_addr = t_ahdr -> arp_data.arp_sip;
						printf("  arp_hdr: src: %s:", inet_ntoa(addr));
						print_mac_address(&t_ahdr->arp_data.arp_sha);
						printf(" , ");
						addr.s_addr = t_ahdr -> arp_data.arp_tip;
						printf("dst: %s:", inet_ntoa(addr));
						print_mac_address(&t_ahdr->arp_data.arp_tha);
						printf("\n");
#endif


//		rte_eth_tx_burst(gDpdkportId, 0, &arp_reply_buf, 1);//最后一个参数：发送数据包的数量
//		rte_pktmbuf_free(arp_reply_buf);
		rte_ring_mp_enqueue_burst(ring -> out, (void *)&arp_reply_buf, 1, NULL);

//		int iii = 0;
//		printf("%d arp-->reply\n", ++iii);

	}
}
#endif

#ifdef ENABLE_MULTHREAD
static int pkt_process(void *arg){
	struct rte_mempool* mbuf_pool = (struct rte_mempool*)arg;
	struct inout_ring* ring = ring_instance();
	while (1){

		struct rte_mbuf* mbufs[MAX_RX_tx_PKT_NUM];
		uint32_t num = rte_ring_mc_dequeue_burst(ring -> in, (void * *)mbufs, MAX_RX_tx_PKT_NUM, NULL);
	
		//逐个处理数据
		uint32_t i = 0;
		for (i = 0; i < num; i++)
		{
			//获取数据包的头指针
			struct rte_ether_hdr* ehdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);

#ifdef ETHER_ARP
			//判断是否为arp协议
			if (ehdr -> ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP))
			{
				//获取arp的头，判断arp协议的目的ip地址是否为DPDK所绑定的这张网卡
				struct rte_arp_hdr* ahdr = (struct rte_arp_hdr*)(ehdr + 1);

//				struct in_addr addr;
//				addr.s_addr = ahdr -> arp_data.arp_tip;
//				printf("-->src: %s , ", inet_ntoa(addr));
//				addr.s_addr = (my_local_ipv4);
//				printf("dst: %s\n", inet_ntoa(addr));


				if (ahdr -> arp_data.arp_tip == my_local_ipv4)
				{
					if (ahdr -> arp_opcode == rte_cpu_to_be_16(RTE_ARP_OP_REQUEST))
					{
						struct rte_mbuf* arp_buf = my_send_arp(mbuf_pool, RTE_ARP_OP_REPLY, ahdr -> arp_data.arp_sha.addr_bytes, ahdr -> arp_data.arp_sip);
						//打印arp的response的arp数据包的信息
						struct in_addr addr;
						struct rte_ether_hdr* t_ehdr = rte_pktmbuf_mtod(arp_buf, struct rte_ether_hdr*);
						printf("arp --> ether: ");
						print_mac_address(&t_ehdr -> s_addr);
						printf(" ");
						print_mac_address(&t_ehdr -> d_addr);

						struct rte_arp_hdr* t_ahdr = rte_pktmbuf_mtod_offset(arp_buf, struct rte_arp_hdr*, sizeof(struct rte_ether_hdr));
						addr.s_addr = t_ahdr -> arp_data.arp_sip;
						printf("  arp_hdr: src: %s:", inet_ntoa(addr));
						print_mac_address(&t_ahdr->arp_data.arp_sha);
						printf(" , ");
						addr.s_addr = t_ahdr -> arp_data.arp_tip;
						printf("dst: %s:", inet_ntoa(addr));
						print_mac_address(&t_ahdr->arp_data.arp_tha);
						printf("\n");
						//打印结束


//						rte_eth_tx_burst(gDpdkportId, 0, &arp_buf, 1);//最后一个参数：发送数据包的数量
//						rte_pktmbuf_free(arp_buf);
						rte_ring_mp_enqueue_burst(ring -> out, (void *)&arp_buf, 1, NULL);

						rte_pktmbuf_free(mbufs[i]);
					}
#ifdef ETHER_ARP_REPLY 
					if (ahdr -> arp_opcode == rte_cpu_to_be_16(RTE_ARP_OP_REPLY))
					{
						struct arp_table* table = my_arp_table_instance();
						if (my_get_dst_macaddr(ahdr -> arp_data.arp_sip) == NULL)
						{
							struct arp_t_node* tnode = rte_malloc("arp_node", sizeof(struct arp_t_node), 0);
							if (tnode != NULL)
							{
								memset(tnode, 0, sizeof(struct arp_t_node));
								tnode -> ip = ahdr -> arp_data.arp_sip;
								rte_memcpy(tnode -> mac, ahdr -> arp_data.arp_sha.addr_bytes, RTE_ETHER_ADDR_LEN);
								tnode -> type = 0;

								t_add(tnode, table -> t_start);
								table -> count++;
							}
						}
#ifdef ETHER_ARP_DEBUG
						//打印出arp表
						struct arp_t_node* p_tnode;
						int ii = 0;
						printf("-----------------  arp table -----------------\n");
						for (p_tnode = table -> t_start; p_tnode != NULL; p_tnode = p_tnode -> next)
						{
							struct in_addr addr;
							printf("%d --> mac: ", ++ii);
							print_mac_address((struct rte_ether_addr *)(p_tnode -> mac));
							addr.s_addr = p_tnode -> ip;
							printf(" -- ip: %s", inet_ntoa(addr));
							printf("\n");							
						}
						printf("\n\n");
#endif
					}
#endif
				}
				continue;
			}

#endif

			//判断IP协议类型是否为IPV4
			if (ehdr -> ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
			{
				continue;
			}

			//获取ip的头指针
			struct rte_ipv4_hdr* iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));


			//判断是否为UDP
			if (iphdr -> next_proto_id == IPPROTO_UDP)
			{
				//获取UDP的头指针
				struct rte_udp_hdr* udphdr = (struct rte_udp_hdr*)(iphdr + 1);
				

				//获取UDP头+数据的长度
				uint16_t data_udp_len = ntohs(udphdr -> dgram_len);
				
				//对数据进行“零终止”处理
				*((char*)udphdr + data_udp_len) = '\0';
			
#ifdef ETHER_SEND
				rte_memcpy(&gDstMac, &(ehdr -> s_addr.addr_bytes), sizeof(gDstMac));

				rte_memcpy(&gSrcIp, &(iphdr -> dst_addr), sizeof(uint32_t));//struct rte_ipv4_hdr定义在<rte_ip.h>中
				rte_memcpy(&gDstIp, &(iphdr -> src_addr), sizeof(uint32_t));

				rte_memcpy(&gSrcPort, &(udphdr -> dst_port), sizeof(uint16_t));//struct rte_udp_hdr定义在<rte_udp.h>中
				rte_memcpy(&gDstPort, &(udphdr -> src_port), sizeof(uint16_t));
#endif
				//打印数据
				struct in_addr addr;
				addr.s_addr = iphdr -> src_addr;
				printf("src: %s:%d , ", inet_ntoa(addr), ntohs(udphdr -> src_port));

				addr.s_addr = iphdr -> dst_addr;
				printf("dst: %s:%d : %s\n", inet_ntoa(addr), ntohs(udphdr -> dst_port), (char*)(udphdr + 1));
#ifdef ETHER_SEND

//				addr.s_addr = gSrcIp;
//				printf("-->src: %s:%d , ", inet_ntoa(addr), ntohs(gSrcPort));
//				addr.s_addr = gDstIp;
//				printf("dst: %s:%d\n", inet_ntoa(addr), ntohs(gDstPort));

				struct rte_mbuf* tx_mbuf = my_send_udp(mbuf_pool, (uint8_t*)(udphdr + 1), data_udp_len);
//				rte_eth_tx_burst(gDpdkportId, 0, &tx_mbuf, 1);//最后一个参数：发送数据包的数量
//				rte_pktmbuf_free(tx_mbuf);
				rte_ring_mp_enqueue_burst(ring -> out, (void *)&tx_mbuf, 1, NULL);
#endif

				//释放内存
				rte_pktmbuf_free(mbufs[i]);
				
			}

#ifdef ETHER_ICMP
			//判断第三层的协议类型是否为ICMP
			if (iphdr -> next_proto_id == IPPROTO_ICMP)
			{
				//获取ICMP的头指针,如同udp一样，紧跟ipv4头之后
				struct rte_icmp_hdr* icmphdr = (struct rte_icmp_hdr*)(iphdr + 1);
				if (icmphdr -> icmp_type == RTE_IP_ICMP_ECHO_REQUEST)
				{
					//传参按顺序，发送，目的MAC，源IP，目的IP
					struct rte_mbuf* icmp_buf = my_send_icmp(mbuf_pool, ehdr -> s_addr.addr_bytes, iphdr -> dst_addr, iphdr -> src_addr, icmphdr -> icmp_ident, icmphdr -> icmp_seq_nb);


//				struct in_addr addr;
//				struct rte_ether_hdr* t_ehdr = rte_pktmbuf_mtod(icmp_buf, struct rte_ether_hdr*);
//				printf("icmp --> ether: ");
//				print_mac_address(&t_ehdr -> s_addr);
//				printf(" ");
//				print_mac_address(&t_ehdr -> d_addr);
//
//				struct rte_ipv4_hdr* t_iphdr = rte_pktmbuf_mtod_offset(icmp_buf, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));
//				addr.s_addr = t_iphdr -> src_addr;
//				printf(" -->src: %s , ", inet_ntoa(addr));
//				addr.s_addr = t_iphdr -> dst_addr;
//				printf("dst: %s\n", inet_ntoa(addr));


//					rte_eth_tx_burst(gDpdkportId, 0, &icmp_buf, 1);//最后一个参数：发送数据包的数量
//					rte_pktmbuf_free(icmp_buf);
					rte_ring_mp_enqueue_burst(ring -> out, (void *)&icmp_buf, 1, NULL);
				}
				rte_pktmbuf_free(mbufs[i]);
			}
#endif

		}

	}
	return 0;
}
#endif

int main(int argc, char* argv[])
{

	//计算本地ip
	my_local_ipv4 = ip_to_32bit(a, b, c, d);


	//初始化DPDK运行环境
	//创建内存池
	//配置和启动网卡端口
	//循环接收数据
	
	if (rte_eal_init(argc, argv) < 0)
	{
		rte_exit(EXIT_FAILURE,"Error with init eal\n");
	}

	struct rte_mempool* mbuf_pool = NULL;
	mbuf_pool = rte_pktmbuf_pool_create("mbuf_pool", MBUF_NUM, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (mbuf_pool == NULL)
	{
		rte_exit(EXIT_FAILURE, "Error with pool create\n");
	}

	conf_start_port(mbuf_pool);


#ifdef ETHER_SEND
	//在配置好网卡并启动之后，DPDK提供了一个接口rte_eth_macaddr_get,可以获取DPDK所绑定的网卡的Mac地址
	//struct rte_ether_addr的原型：struct rte_ether_addr {
	//	uint8_t addr_bytes[RTE_ETHER_ADDR_LEN];
	//	}
	//本质上也是一个数组而已，仅仅套了一层结构体的“皮”
	rte_eth_macaddr_get(gDpdkportId, (struct rte_ether_addr*)gSrcMac);
#endif

#ifdef ETHER_ARP_REPLY_TIMER
	rte_timer_subsystem_init();
	struct rte_timer arp_timer;
	rte_timer_init(&arp_timer);
	
	uint64_t hz;
	unsigned lcore_id;
	hz = rte_get_timer_hz();
	lcore_id = rte_lcore_id();
	rte_timer_reset(&arp_timer, hz, PERIODICAL, lcore_id, my_arp_timer_cb, mbuf_pool);//最后一个参数？？没懂什么意思
#endif

#ifdef ENABLE_RINGBUFFER
	//在此初始化ring
	struct inout_ring* ring = ring_instance();
	if (ring == NULL){
		rte_exit(EXIT_FAILURE, "Error with init ring\n");
	}
	if (ring -> in == NULL){
		ring -> in = rte_ring_create("in ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
	}
	if (ring -> out == NULL){
		ring -> out = rte_ring_create("out ring", RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
	}

#endif

#ifdef ENABLE_MULTHREAD
	rte_eal_remote_launch(pkt_process, mbuf_pool, rte_get_next_lcore(lcore_id, 1, 0));
#endif


	while (1)
	{
		//持续接收数据
		//rx
		struct rte_mbuf* rx[MAX_RX_tx_PKT_NUM];
		uint16_t num = rte_eth_rx_burst(gDpdkportId, 0, rx, MAX_RX_tx_PKT_NUM);
		if (num > MAX_RX_tx_PKT_NUM)
		{
			rte_exit(EXIT_FAILURE, "rx burst num > MAX");
		}else if (num > 0)
		{
			rte_ring_sp_enqueue_burst(ring -> in, (void**)rx, num, NULL);
		}

		//tx
		struct rte_mbuf* tx[MAX_RX_tx_PKT_NUM];
		uint32_t de_pkt_num =  rte_ring_sc_dequeue_burst(ring -> out, (void * *) tx, MAX_RX_tx_PKT_NUM, NULL);
		if (de_pkt_num > 0){
			rte_eth_tx_burst(gDpdkportId, 0, tx, de_pkt_num);
			uint32_t tx_i = 0;
			for (tx_i = 0; tx_i < de_pkt_num; tx_i++){
				rte_pktmbuf_free(tx[tx_i]);//发送数据之后释放掉内存空间
			}
		}
	
#ifdef ETHER_ARP_REPLY_TIMER
		static uint64_t prev_tsc = 0, cur_tsc;//全局
		uint64_t diff_tsc;
		cur_tsc = rte_rdtsc();
		diff_tsc = cur_tsc - prev_tsc;
		if (diff_tsc > TIMER_RESOLUTION_CYCLES) {
			rte_timer_manage();
			prev_tsc = cur_tsc;
		}
#endif
	}

	return 0;
}
