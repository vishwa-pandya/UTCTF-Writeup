# UTCTF 2026 Writeup
UTCTF 2026 was a Jeopardy-style CTF held by the [Information and Security Society](https://isss.io) at UT Austin from 13th to 15th March, 2026. I participated in this CTF and had a total of 4 solves. My favourite three from them are listed here, in order of how much I enjoyed solving them:
## 1. Breadcrumbs
The challenge description gave me [this](https://gist.github.com/garvk07/3f9c505068c011e0fd6abd9ddf56aecb) Github link and said, "Follow the breadcrumbs." The Github page led to a file named `start.txt`, which had the following string:
```aHR0cHM6Ly9naXN0LmdpdGh1Yi5jb20vZ2FydmswNy9iYTQwNjQ2MGYyZTkzMmI1NDk2Y2EyNTk3N2JlMjViZQ==```
Judging by the `==` at the end, my first thought was to decrypt it using Base64, which led to [another Github file](https://gist.github.com/garvk07/ba406460f2e932b5496ca25977be25be) named `poems.txt`, which had a strange quatrain I couldn't understand:
```
Gather your wits, the path winds on from here,
In shadows deep, the truth is never clear,
Secrets hide where few would dare to look,
Three letters follow, open up the book.
```
Fortunately, at the end of the text file was another Github [link](https://gist.github.com/garvk07/963e70be662ea81e96e4e63553038d1a) which led to a python file named `analysis.py` containing a long alphanumeric string in its comments: 
`68747470733a2f2f676973742e6769746875622e636f6d2f676172766b30372f3564356566383539663533306333643539336134613363373538306432663239`  
Judging by the letters being all from a-f, I correctly guessed that it was a hexadecimal number. Converting it into base 10 and then into bytes resulted in [this](https://gist.github.com/garvk07/5d5ef859f530c3d593a4a3c7580d2f29) Github link, which had a text file containing: 
`hgsynt{s0yy0j1at_gu3_pe4jy_ge41y}`  
Which I quickly converted into the flag `utflag{f0ll0w1ng_th3_cr4wl_tr41l}` using a Caesar cipher decoder.
## 2. Fortune Teller
This cryptography problem gave me a txt file, which said that the "team" used a Linear Congruential Generator according to the formula:  
$$X_{n+1} = (aX_n + c) \pmod{m}$$  
with m being given and a and c secret.
The first four outputs were also given in the file itself. I realised that the outputs could be used to determine a and c, which would then give me output_5 to be used to unencrypt the ciphertext to get the flag.
My operations on the outputs are given in this python script:  
```python  
m = 4294967296
o1 = 4176616824
o2 = 2681459949
o3 = 1541137174
o4 = 3272915523
#Isolate a from c by subtracting:
a = ((o2 - o3) * pow((o1 - o2), -1, m))%m #assume a and m are coprime
#Finding c is trivial now:
c = (o2 - a * o1) % m
o5 = (a * o4 + c) % m
print(o5)
```  
`output_5` came out to be 1233863684, to be used as a repeating 4-byte XOR key. Decrypting the cyphertext gave me the flag: `utflag{pr3d1ct_th3_futur3_lcg}`  
## 3. Oblivious Error
This problem's description mentioned an "RSA-based 1,2 oblivious transfer protocol", which was something I had to learn from Google. Attached was a txt file and a netcat command regarding the port.  
The txt file seemed to contain an excerpt from a python script in which the user was prompted for a value of k (which seemed more or less in agreement with the protocol) and was followed by the line:  `v = (x0 + (int(k) ^ e)) % N`  
This told me two important things: One, instead of allowing the user to choose their bit and making them calculate v accordingly, the program went ahead with a fixed `x0` which was strange. Two, the correct protocol involves raising k to the power of e modulo N in accordance with RSA. But the creator's friend made a mistake by using the `^` symbol, which in python is to be used for the XOR operator.  
The challenge description said it plainly: The flag was to be found by decrypting the messages. Since the XOR operation made RSA-based decryption meaningless, I knew that the decryption was only possible by working around the eventual `pow((v - x0), d, N)` and `pow((v - x1), d, N)` steps.  
To do this I devised a simple approach: Since running the `nc` port command gave me `e`, `x0`, `x1`, and `N`, followed by a prompt for `k`, I would calculate `k` so that `v - x0` or `v - x1` would be exactly `0`. Mathematically finding this `k` was simple:  
`k = -x0 ^ e` or `k = (x1 - x0) ^ e`  
Entering the first `k` into the prompt gave me two messages, each of which I then converted into bytes. One of them was gibberish and the other one was a red herring flag. The second `k`, however, gave me the correct flag (`utflag{my_obl1v10u5_fr13nd_ru1n3d_my_c0de}`) on following the same steps.