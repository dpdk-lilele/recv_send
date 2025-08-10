#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_mempool.h>
#include <stdio.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <rte_memcpy.h>

#define ETHER_SEND

#ifdef ETHER_SEND
static uint8_t gSrcMac[RTE_ETHER_ADDR_LEN];//RTE_ETHER_ADDR_LEN定义在<rte_ether>中，值为6
static uint8_t gDstMac[RTE_ETHER_ADDR_LEN];

static uint32_t gSrcIp;
static uint32_t gDstIp;

static uint16_t gSrcPort;
static uint16_t gDstPort;
#endif

const uint16_t  MAX_RX_PKT_NUM = 32;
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
	struct rte_eth_conf eth_conf = eth_conf_default;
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

static struct rte_mbuf* my_send(struct rte_mempool* mbuf_pool, uint8_t* data, uint16_t my_data_len)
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
int main(int argc, char* argv[])
{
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
	rte_eth_macaddr_get(gDpdkportId, (struct rte_ether_addr*)&gSrcMac);
#endif

	while (1)
	{
		//持续接收数据
		struct rte_mbuf* mbufs[MAX_RX_PKT_NUM];
		uint16_t num = rte_eth_rx_burst(gDpdkportId, 0, mbufs, MAX_RX_PKT_NUM);
		if (num > MAX_RX_PKT_NUM)
		{
			rte_exit(EXIT_FAILURE, "rx burst num > MAX");
		}


//		if (num != 0)
//		{
//
//			printf("%d\n", num);
//		}

		//逐个处理数据
		int i = 0;
		for (i = 0; i < num; i++)
		{
			//获取数据包的头指针
			struct rte_ether_hdr* ehdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);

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
				rte_memcpy(gDstMac, ehdr -> s_addr.addr_bytes, RTE_ETHER_ADDR_LEN);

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

				struct rte_mbuf* tx_mbuf = my_send(mbuf_pool, (uint8_t*)(udphdr + 1), data_udp_len);
				rte_eth_tx_burst(gDpdkportId, 0, &tx_mbuf, 1);//最后一个参数：发送数据包的数量
				rte_pktmbuf_free(tx_mbuf);

#endif

				//释放内存
				rte_pktmbuf_free(mbufs[i]);
				
			}

		}
	}

	return 0;
}
