/* SPDX-License-Identifier: GPL-2.0-only */
#include "config.c"

int main(void)
{
	static struct {
		const char *peer;
		char rules[80];
		int expected;
	} cases[] = {
		{ "192.0.2.42", "192.0.2.42", 1 },
		{ "192.0.2.42", "192.0.2.43", 0 },
		{ "2001:db8::1", "[2001:db8::1]", 1 },
		{ "2001:db8::1", "[2001:db8:0:1::1]", 0 },
		{ "192.0.2.42", "192.0.2.0/24 ", 1 },
		{ "192.0.2.42", "192.0.2.0/24\t", 1 },
		{ "192.0.2.127", "192.0.2.128/25", 0 },
		{ "192.0.2.128", "192.0.2.128/25", 1 },
		{ "192.0.2.42", "192.0.2.42/32", 1 },
		{ "192.0.2.42", "192.0.2.43/32", 0 },
		{ "192.0.2.42", "0.0.0.0/0", 1 },
		{ "2001:db8::1", "[2001:db8::1]/128\r", 1 },
		{ "2001:db8::2", "[2001:db8::1]/128", 0 },
		{ "2001:db8:0:1::1", "[2001:db8::]/63", 1 },
		{ "2001:db8:0:2::1", "[2001:db8::]/63", 0 },
		{ "192.0.2.42", "[::]/0", 0 },
		{ "2001:db8::1", "0.0.0.0/0", 0 },
		{ "192.0.2.42", "[::]/0, 192.0.2.0/24", 1 },
		{ "2001:db8::1", "0.0.0.0/0, [2001:db8::]/64", 1 },
		{ "192.0.2.42", "0.0.0.0/", 0 },
		{ "192.0.2.42", "0.0.0.0/  ", 0 },
		{ "192.0.2.42", "192.0.2.0/24 x", 0 },
		{ "192.0.2.42", "192.0.2.42/33 ", 0 },
		{ "2001:db8::1", "[2001:db8::1]/129", 0 },
	};
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		union sockaddress from = {};

		if (inet_pton(AF_INET, cases[i].peer, &from.sa_in.sin_addr) == 1)
			from.sa.sa_family = AF_INET;
		else if (inet_pton(AF_INET6, cases[i].peer, &from.sa_in6.sin6_addr) == 1)
			from.sa.sa_family = AF_INET6;
		else
			return 1;
		if (initiator_address_match(&from, cases[i].rules) != cases[i].expected) {
			fprintf(stderr, "unexpected ACL result for case %zu (%s)\n", i, cases[i].peer);
			return 1;
		}
	}
	return 0;
}
