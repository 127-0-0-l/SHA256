using System.Text;

namespace SHA256
{
    public static class SHA256
    {
        private const int BLOCK_SIZE = 64;
        private const int MSG_TAIL_SIZE = 8;
        private const int WORDS_COUNT = 64;

        private static uint h0, h1, h2, h3, h4, h5, h6, h7;

        private static readonly uint[] K = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

        private static readonly object locker = new object();

        static SHA256()
        {
            ResetInitHash();
        }

        public static byte[] GetHash(FileInfo file)
        {
            if (!file.Exists)
                throw new FileNotFoundException();

            lock (locker)
            {
                byte[] buffer = new byte[BLOCK_SIZE];
                int bytesRead = 0;
                ulong totalBytes = 0;

                using (FileStream fs = File.OpenRead(file.FullName))
                {
                    do
                    {
                        Array.Clear(buffer);
                        bytesRead = fs.Read(buffer, 0, buffer.Length);
                        totalBytes += (ulong)bytesRead;

                        if (bytesRead <= buffer.Length - 8 - 1)
                            PadMsgBlock(buffer, bytesRead, totalBytes);

                        if (bytesRead < buffer.Length && bytesRead > buffer.Length - 8 - 1)
                        {
                            byte[] tmp = new byte[BLOCK_SIZE * 2];
                            buffer.CopyTo(tmp, 0);
                            PadMsgBlock(tmp, bytesRead, totalBytes);

                            for (int i = 0; i < BLOCK_SIZE; i++)
                                buffer[i] = tmp[i];

                            ProcessBlock(buffer);

                            for (int i = BLOCK_SIZE; i < BLOCK_SIZE * 2; i++)
                                buffer[i - BLOCK_SIZE] = tmp[i];
                        }

                        ProcessBlock(buffer);

                    } while (bytesRead == BLOCK_SIZE);
                }

                return GetResultHash();
            }
        }

        public static string ToString(byte[] input)
        {
            StringBuilder sb = new StringBuilder();

            foreach (byte b in input)
            {
                sb.Append($"{b:X2}");
            }

            return sb.ToString();
        }

        private static void ProcessBlock(byte[] buffer)
        {
            uint[] words = GenerateWords(buffer);
            Compress(words);
        }

        private static void PadMsgBlock(byte[] buffer, int bytesRead, ulong msgLength)
        {
            msgLength *= 8;

            buffer[bytesRead] = 0x80;

            for (int i = 0; i < MSG_TAIL_SIZE; i++)
                buffer[buffer.Length - MSG_TAIL_SIZE + i] =
                    (byte)(msgLength >> ((MSG_TAIL_SIZE - (i + 1)) * 8));
        }

        private static uint[] GenerateWords(byte[] block)
        {
            uint[] words = new uint[WORDS_COUNT];

            for (int i = 0; i < 16; i++)
            {
                words[i] = (uint)(
                    (block[i * 4 + 0] << 24) |
                    (block[i * 4 + 1] << 16) |
                    (block[i * 4 + 2] << 8) |
                    (block[i * 4 + 3]));
            }

            for (int i = 16; i < WORDS_COUNT; i++)
            {
                uint s0 = RightRotate(words[i - 15], 7) ^ RightRotate(words[i - 15], 18) ^ (words[i - 15] >> 3);
                uint s1 = RightRotate(words[i - 2], 17) ^ RightRotate(words[i - 2], 19) ^ (words[i - 2] >> 10);
                words[i] = words[i - 16] + s0 + words[i - 7] + s1;
            }

            return words;
        }

        private static uint RightRotate(uint word, int bits) => (word >> bits) | (word << (32 - bits));

        private static void Compress(uint[] words)
        {
            uint a = h0, b = h1, c = h2, d = h3;
            uint e = h4, f = h5, g = h6, h = h7;

            for (int i = 0; i < WORDS_COUNT; i++)
            {
                uint S0 = RightRotate(a, 2) ^ RightRotate(a, 13) ^ RightRotate(a, 22);
                uint S1 = RightRotate(e, 6) ^ RightRotate(e, 11) ^ RightRotate(e, 25);

                uint choice = (e & f) ^ ((~e) & g);
                uint majority = (a & b) ^ (a & c) ^ (b & c);

                uint temp1 = h + S1 + choice + K[i] + words[i];
                uint temp2 = S0 + majority;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            h0 += a; h1 += b; h2 += c; h3 += d;
            h4 += e; h5 += f; h6 += g; h7 += h;
        }

        private static byte[] GetResultHash()
        {
            byte[] hash = new byte[32];
            PutUInt32(h0, hash, 0);
            PutUInt32(h1, hash, 4);
            PutUInt32(h2, hash, 8);
            PutUInt32(h3, hash, 12);
            PutUInt32(h4, hash, 16);
            PutUInt32(h5, hash, 20);
            PutUInt32(h6, hash, 24);
            PutUInt32(h7, hash, 28);

            ResetInitHash();

            return hash;
        }

        private static void PutUInt32(uint x, byte[] dst, int offset)
        {
            dst[offset] = (byte)(x >> 24);
            dst[offset + 1] = (byte)(x >> 16);
            dst[offset + 2] = (byte)(x >> 8);
            dst[offset + 3] = (byte)x;
        }

        private static void ResetInitHash()
        {
            h0 = 0x6a09e667;
            h1 = 0xbb67ae85;
            h2 = 0x3c6ef372;
            h3 = 0xa54ff53a;
            h4 = 0x510e527f;
            h5 = 0x9b05688c;
            h6 = 0x1f83d9ab;
            h7 = 0x5be0cd19;
        }
    }
}
