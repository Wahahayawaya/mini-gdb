/* target.c -- 被调试的示例程序
 * 编译: gcc -g -O0 -no-pie target.c -o target
 */
#include <stdio.h>

static int compute(int a, int b)
{
    int x = a + 10;      /* 局部变量 1 */
    int y = b * 2;       /* 局部变量 2 */
    int z = x + y;       /* 断点打在这一行 */
    if (z%2) {
        int c = x >>2;
        z += c;
    }
    return z;
}

int main(void)
{
    int r = compute(5, 7);
    printf("result = %d\n", r);
    return 0;
}
