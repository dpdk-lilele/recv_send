#include <stdio.h>
#include <string.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>


#define UDP_APP_RECV_BUFFER_SIZE 128

int main(int argc, char * argv[])
{
	//创建套接字
	int my_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (my_socket_fd == -1)
	{
		printf("socket create fail\n");
		return -1;
	}

	//绑定，bind
	struct sockaddr_in addr;
	struct sockaddr_in clientaddr;
	memset(&addr, 0, sizeof(struct sockaddr_in));
	memset(&clientaddr, 0, sizeof(struct sockaddr_in));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(8080);

	addr.sin_addr.s_addr = inet_addr("192.168.153.130");
	if (bind(my_socket_fd, (struct sockaddr*)&addr, sizeof(struct sockaddr_in)) < 0)
	{
		printf("bind fail\n");
		return -1;
	}

	char buffer[UDP_APP_RECV_BUFFER_SIZE] = {0};
	socklen_t addrlen = sizeof(struct sockaddr_in);
	while (1)
	{
		if (recvfrom(my_socket_fd, buffer, UDP_APP_RECV_BUFFER_SIZE, 0, (struct sockaddr*)&clientaddr, &addrlen) < 0){
			continue;
		}else{
			printf("recv from %s:%d, data:%s\n", inet_ntoa(clientaddr.sin_addr), ntohs(clientaddr.sin_port), buffer);
			sendto(my_socket_fd, buffer, strlen(buffer), 0, (struct sockaddr*)&clientaddr, sizeof(struct sockaddr_in));
		}
	}

	close(my_socket_fd);
	return 0;
}
