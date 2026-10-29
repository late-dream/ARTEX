import sys
import os

def xor_cipher(file_path, key_str):
    # 1. 检查文件是否存在
    if not os.path.exists(file_path):
        print(f"[-] 错误: 文件 '{file_path}' 不存在。")
        return

    # 2. 将密钥转换为字节数组
    # 这样无论是 '123456' 还是 'abc' 都能循环使用
    key_bytes = key_str.encode('utf-8')
    key_len = len(key_bytes)
    
    if key_len == 0:
        print("[-] 错误: 密钥不能为空。")
        return

    try:
        # 3. 读取原始二进制文件
        with open(file_path, 'rb') as f:
            data = f.read()
        
        print(f"[+] 成功读取文件: {file_path} ({len(data)} 字节)")
        print(f"[+] 正在使用密钥 '{key_str}' 进行异或运算...")

        # 4. 执行异或运算 (使用 bytearray 提高效率)
        output_data = bytearray(len(data))
        for i in range(len(data)):
            output_data[i] = data[i] ^ key_bytes[i % key_len]
            
            # 生成新文件
            out_file_path = "shellcode_encrypted.bin"

        # 6. 写入新文件
        with open(out_file_path, 'wb') as f:
            f.write(output_data)

        print(f"[+] 处理完成！结果已保存至: {out_file_path}")

    except Exception as e:
        print(f"[-] 运行过程中发生错误: {e}")

if __name__ == "__main__":
    # 确保命令行参数数量正确
    if len(sys.argv) != 3:
        print("使用方法错误！")
        print("用法: python jm.py <文件路径> <密钥>")
        print("示例: python jm.py ./shellccode.bin 123456")
        sys.exit(1)

    # 获取命令行参数
    target_file = sys.argv[1]
    secret_key = sys.argv[2]

    xor_cipher(target_file, secret_key)