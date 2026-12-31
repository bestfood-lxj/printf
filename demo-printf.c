#include <stdio.h>
#include <string.h>

/**
 * demo-printf.c
 *
 * 演示 printf 格式化字符串漏洞如何导致读取到错误的内存数据：
 *   - 正确情况：占位符与参数一一对应，输出 ('a', 'b', 'c')
 *   - 错误情况：格式化字符串缺少对应参数或直接传入不可控用户输入时，
 *               printf 会越界读取寄存器和栈上的其他变量，
 *               从而错误地读出相邻的敏感数据 ('x', 'y', 'z')
 *
 * 编译：gcc -Wall -Wno-format -Wno-format-security demo-printf.c -o demo-printf
 * 运行：./demo-printf
 */

/* 场景 1：正常调用，格式占位符与参数完全匹配 */
static void demo_correct(void) {
    char a = 'a', b = 'b', c = 'c';

    printf("=== 场景 1：正常的 printf 调用 ===\n");
    printf("预期输出: ('a', 'b', 'c')\n");
    printf("实际输出: ('%c', '%c', '%c')\n\n", a, b, c);
}

/* 场景 2：占位符数量/位置与参数不匹配，读取栈上的相邻数据 */
static void demo_wrong_memory_missing_args(void) {
    /* 使用 volatile 确保编译器把 'x', 'y', 'z' 真正放到当前函数的栈帧中，
       并没有把它们作为参数传递给下面的 printf */
    volatile char secret_x = 'x';
    volatile char secret_y = 'y';
    volatile char secret_z = 'z';

    printf("=== 场景 2：格式化字符串参数缺失 / 错位读取 ===\n");
    printf("栈上敏感变量地址: secret_x=%p, secret_y=%p, secret_z=%p\n",
           (const void *)&secret_x,
           (const void *)&secret_y,
           (const void *)&secret_z);
    printf("注意：下面的 printf 没有传入 secret_x/y/z，但仍会从栈内存读出它们。\n");

    /* 在 x86_64 SysV ABI 下：
       前 5 个额外参数来自寄存器 (rsi, rdx, rcx, r8, r9)，
       从第 6 个参数 (%6$) 开始，printf 会直接按 8 字节步长读取当前栈帧。
       下面用循环演示从栈上越界窥探到 16 进制值，再演示精准读取位置。 */
    printf("使用 %%p 连续泄露栈/寄存器内容:\n  ");
    printf("%p %p %p %p %p %p %p %p\n\n");
}

/* 场景 3：经典的格式化字符串漏洞 —— 直接把用户输入当作格式字符串 */
static void demo_format_string_vuln(const char *user_input) {
    /* 模拟同一栈帧中存放的敏感信息（未传给 printf） */
    volatile char secret[4] = "xyz";
    const char *secret_ptr = (const char *)secret;
    (void)secret_ptr; /* 故意不传给 printf */

    printf("=== 场景 3：printf(user_input) 格式化字符串漏洞 ===\n");
    printf("敏感数据 secret=\"%s\" (位于栈上 %p)\n", (const char *)secret, (const void *)secret);

    printf("\n[危险写法] printf(user_input):\n  ");
    printf(user_input);
    printf("\n");

    printf("\n[安全写法] printf(\"%%s\", user_input):\n  ");
    printf("%s", user_input);
    printf("\n\n");
}

/* 场景 4：演示正确的 ('a','b','c') 与被错误读出的 ('x','y','z') 对比 */
static void demo_abc_vs_xyz(void) {
    /* 这三个字符模拟原本保存在栈上/其他位置的非预期数据 */
    volatile char secret[4] = {'x', 'y', 'z', '\0'};

    /* 构造一个指向栈上 'x','y','z' 的数组（模拟函数调用约定中的栈布局残留） */
    volatile long leak_slot_x = (long)secret[0];
    volatile long leak_slot_y = (long)secret[1];
    volatile long leak_slot_z = (long)secret[2];
    (void)leak_slot_x;
    (void)leak_slot_y;
    (void)leak_slot_z;

    printf("=== 场景 4：读取错误内存对比（预期 'a','b','c' vs 读出 'x','y','z'） ===\n");
    printf("正常传参调用: ('%c', '%c', '%c')\n", 'a', 'b', 'c');

    /* 利用 POSIX 位置参数 %N$c 直接从栈上读取未传入的 3 个字节。
       注意：这里并没有把 secret 或 leak_slot_* 传给 printf！ */
    printf("通过未匹配参数的占位符直接读取栈帧 (前 12 个参数槽位):\n");
    printf("  1..6  : %1$#lx %2$#lx %3$#lx %4$#lx %5$#lx %6$#lx\n");
    printf("  7..12 : %7$#lx %8$#lx %9$#lx %10$#lx %11$#lx %12$#lx\n");
    printf("  说明：ASCII 中 'x'=0x78, 'y'=0x79, 'z'=0x7a。\n");
    printf("  （第 10 个槽位 0x7a7978... 则是小端序存放的 \"xyz\"）\n");

    /* 直接以 %c 解释第 7、8、9 个未传入的槽位，注意这里同样没有任何参数！ */
    printf("错误越界读取 (%%7$c, %%8$c, %%9$c，未传任何参数): ('%7$c', '%8$c', '%9$c')\n");
}

int main(void) {
    demo_correct();
    demo_wrong_memory_missing_args();

    /* 模拟攻击者输入的格式化字符串：
       在安全场景下应该被原样当成文本输出，而不是被 printf 解析 */
    const char *attacker_input = "%p %p %p %p %p %p %p %p";
    demo_format_string_vuln(attacker_input);

    demo_abc_vs_xyz();

    return 0;
}
