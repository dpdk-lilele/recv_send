#include <rte_eal.h>
#include <stdio.h>
#include <rte_debug.h>
#include <stdlib.h>
#include <rte_mbuf.h>
#include <rte_ethdev.h>
#include <stdint.h>
#include <arpa/inet.h>

const int NUM_MBUF = 4096 - 1;
const int BURST_SIZE = 32;

static const struct rte_eth_conf port_conf_default = {
	.rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN}
};

uint16_t gDpdkportId = 0;//端口（网卡）的ID
static void ng_init_port(struct rte_mempool* mbuf_pool)//设置一个网口来接受数据
{
	int num = rte_eth_dev_count_avail();//用于获取系统中可用的DPDK以太网设备（网络接口卡，NIC）的数量，这里的“可用”是指已被DPDK初始化并准备好使用的设备。返回值：一个整数num，找不到任何可用的设备，返回0；发生错误，会返回一个负值
	if (num == 0)
	{
		rte_exit(EXIT_FAILURE, "No Supported eth found\n");//找不到支持eth的设备
	}


	struct rte_eth_dev_info dev_info;
	rte_eth_dev_info_get(gDpdkportId, &dev_info);//get出默认的网卡信息

	const int num_rx_queues = 1;
	const int num_tx_queues = 0;
	struct rte_eth_conf port_conf = port_conf_default;
	rte_eth_dev_configure(gDpdkportId, num_rx_queues, num_tx_queues, &port_conf);//配置rx和tx队列的数量

	if (rte_eth_rx_queue_setup(gDpdkportId, 0, 128, rte_eth_dev_socket_id(gDpdkportId), NULL, mbuf_pool) < 0 )
		//为端口配置接收队列
		//					  （端口ID， 队列ID，结点数量，socket_id，指向rte_eth_rxconf结构体的指针，指向地址池的指针）
	{
		rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");//无法设置接收队列
	}


	if (rte_eth_dev_start(gDpdkportId) < 0)
	{
		rte_exit(EXIT_FAILURE, "Could not start\n");
	}


}

int main(int argc, char *argv[])
{

	if (rte_eal_init(argc, argv) < 0)//初始化DPDK运行环境
	{
		rte_exit(EXIT_FAILURE, "Error with EAL init\n");//rte_exit()终止函数
	}

	struct rte_mempool* mbuf_pool  = rte_pktmbuf_pool_create("mbuf_pool", NUM_MBUF, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());//设置内存池
	if (mbuf_pool == NULL)
	{
		rte_exit(EXIT_FAILURE, "Could not create buf pool\n");
	}

	ng_init_port(mbuf_pool);//设置一个网口来接收数据

	while (1)//持续接收和处理数据包
	{
		//接收数据
		//struct rte_mbuf代表了DPDK中的一个数据包
		//
		struct rte_mbuf* mbufs[BURST_SIZE];//指针数组，mbufs可以存放BURST_SIZE个struct mbuf*(地址)
		uint16_t num_recvd = rte_eth_rx_burst(gDpdkportId, 0, mbufs, BURST_SIZE);
		//                             函数会将接收到的数据包的地址存放在这个指针数组中
		//返回实际接收到的数据包的数量
		if (num_recvd > BURST_SIZE)
		{
			rte_exit(EXIT_FAILURE, "Error receiving from eth\n");
		}

		//遍历接收到的数据包
		unsigned i = 0;
		for (i = 0; i < num_recvd; i++)
		{
			//获取以太网的头指针
			//rte_pktmbuf_mtod();是一个宏，
			//第一个参数：指向 struct rte_mbuf 的指针，代表一个存放数据的数据包缓冲区。
			//获取mbuf中数据的起始位置（函数内部需计算），并将其转换为指定形式。
			struct rte_ether_hdr* ehdr = rte_pktmbuf_mtod(mbufs[i], struct rte_ether_hdr*);


			//检查以太网类型是否为ipv4
			//ehdr是指向以太网数据包头部的指针，类型为 struct rte_ether_hdr*
			//ether_type 是struct rte_ether_hdr结构体中的一个字段，它标识了以太网帧中封装的上层协议类型。
			//			以太网类型字段，通常是网络字节序
			//rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)将主机字节序的IPV4类型值转换成网络字节序进行比较
			//
			if (ehdr -> ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
			{
				continue;//如果不是，跳过当前包
			}


			//获取IPV4头指针
			struct rte_ipv4_hdr* iphdr = rte_pktmbuf_mtod_offset(mbufs[i], struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));



			//检查IP协议类型是否为UDP
			if (iphdr->next_proto_id == IPPROTO_UDP) 
			{

				struct rte_udp_hdr *udphdr = (struct rte_udp_hdr *)(iphdr + 1);

				uint16_t length = ntohs(udphdr->dgram_len);
				*((char*)udphdr + length) = '\0';

				struct in_addr addr;
				addr.s_addr = iphdr->src_addr;
				printf("src: %s:%d, ", inet_ntoa(addr), udphdr->src_port);

				addr.s_addr = iphdr->dst_addr;
				printf("dst: %s:%d, %s\n", inet_ntoa(addr), udphdr->src_port, 
					(char *)(udphdr+1));

				rte_pktmbuf_free(mbufs[i]);
			}



		}
	}

	
	return 0;
}

