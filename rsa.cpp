#include <bits/stdc++.h>
#include <gmpxx.h>
using namespace std;
mpz_class modpow(const mpz_class &base,const mpz_class &exp,const mpz_class &mod){
    mpz_class ans;
    mpz_powm(ans.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return ans;
}
mpz_class mod_inverse(const mpz_class &e, const mpz_class &phi){
    mpz_class d;
    int exists = mpz_invert(d.get_mpz_t(), e.get_mpz_t(), phi.get_mpz_t());
    const mpz_class err("-1");
    if(!exists)
        return err;
    return d;
}
bool miller_rabin(const mpz_class &n,int k=20){
    if(n<2)
        return false;
        if(n==2 || n==3)
            return true;
    if(n%2==0)return false;
    mpz_class d = n - 1;
    int r = 0;
    // Factor out n-1 =(2^r)*d
    while(d%2==0){
        d /= 2;
        r++;
    }
    gmp_randclass rng(gmp_randinit_mt); /*The flag gmp_randinit_mt tells the constructor to generate a 
    random number generator object using the Mersenne Twister pseudorandom number generation algorithm*/

    rng.seed((unsigned long)random_device{}());
    for(int i = 0; i < k;i++){ //Repeat the process for K witnesses ,here k=20 which reduces the probability of n not being prime to 4^(-20)
        mpz_class a = rng.get_z_range(n - 4)+2; //Pick a random number from [0,n-4] shift by 2 units to get to [2,n-2] 
        mpz_class x = modpow(a, d, n); //Calculate a^d (mod n)
        if(x==1 || x==n-1)
            continue;
        bool passed = false;
        for (int j = 0; j < r - 1;j++){
            x = (x * x) % n; // jump to the mod square of x
            if(x==n-1){ // This is the second last term of the sequence, (n-1)*2 under mod n would give 1 at which point we can declare that x is a witness to the primality of n 
                passed = true;
                break;
            }
        }
        if(!passed)
            return false;
    }
    return true;
}
mpz_class prime_gen(int bits){
    gmp_randclass rng(gmp_randinit_mt);
    rng.seed((unsigned long)random_device{}());
    while(true){
        mpz_class candidate = rng.get_z_bits(bits);
        mpz_setbit(candidate.get_mpz_t(), bits - 1); //Set the MSB to ensure correct "bits" length
        mpz_setbit(candidate.get_mpz_t(), bits - 2); //Avoid weak near-power of 2 Primes which are computationally easy to find
        mpz_setbit(candidate.get_mpz_t(), 0);//Set LSB to ensure odd numbers
        if(miller_rabin(candidate))
            return candidate;
    }
}
class PublicKey{
    public:
    mpz_class e;
    mpz_class n;
};
class PrivateKey{
    public:
    mpz_class d; // e*d = 1 mod(phi(n))
    mpz_class n; //n=p*q
    // For CRT decryption
    mpz_class p, q;
    mpz_class dp; // d mod(p-1)
    mpz_class dq; //d mod(q-1)
    mpz_class qinv; // q^-1 mod(p)
};
class RSAKeyPair{
    public:
    PublicKey pub;
    PrivateKey priv;
};
RSAKeyPair keygen(int bits=2048){
    cout << "Key generation: " << endl;
    mpz_class p = prime_gen(bits / 2);  
    cout << "Prime p: " << p<< endl;
    mpz_class q = prime_gen(bits / 2);
    while(p==q){
        q = prime_gen(bits / 2);
    }
    cout <<"Prime q: " << q << endl;
    //Modulus
    mpz_class n = p * q;
    //Euler's Totient Function
    mpz_class phi = (p - 1) * (q - 1);
    //Public Exponent 65537 = 0x10001 = (2^16 -1),prime and faster encryption
    mpz_class e = 65537;
    //Private exponent 'd'
    mpz_class d = mod_inverse(e, phi);
    // CRT decryption values
    mpz_class dp = d % (p - 1);
    mpz_class dq = d % (q - 1);
    mpz_class qinv = mod_inverse(q, p);
    RSAKeyPair kp;
    kp.pub.e = e;
    kp.pub.n = n;
    kp.priv.d = d;
    kp.priv.n = n;
    kp.priv.p = p;
    kp.priv.q = q;
    kp.priv.dp = dp;
    kp.priv.dq = dq;
    kp.priv.qinv = qinv;
    return kp;
}
mpz_class message_to_mpz(const string &message){
    mpz_class m;
    mpz_import(m.get_mpz_t(), message.size(), 1, 1, 0, 0,message.data());
    return m;
}
string mpz_to_str(const mpz_class &m){
    if(m==0)
        return "";
    size_t count = 0;
    void *raw = mpz_export(nullptr, &count, 1, 1, 0, 0, m.get_mpz_t());
    string s(static_cast<char *>(raw), count);
    free(raw);
    return s;
}
mpz_class rsa_encrypt(const mpz_class &m,const PublicKey &pub){
    //Convert M to cipher text C = M^e mod(n)
    mpz_class c = modpow(m, pub.e, pub.n);
    return c;
}
mpz_class rsa_decrpyt(const mpz_class &c,const PrivateKey &priv){
    //Calculate C^d mod(n) to decipher it 
    mpz_class deciphered_text = modpow(c, priv.d, priv.n);
    return deciphered_text;
}
mpz_class rsa_decrpyt_CRT(const mpz_class &c,const PrivateKey &priv){
    // Decrypting using Chinese Remainder Theorem ~4x faster than rsa_decrypt
    mpz_class m1 = modpow(c, priv.dp, priv.p);
    mpz_class m2 = modpow(c, priv.dq, priv.q);
    mpz_class h = (priv.qinv * (m1 - m2)) % priv.p;
    if(h<0)
        h += priv.p;
    return m2 + h * priv.q;
}
vector<mpz_class> block_encrypt(const string &message,const PublicKey &pub){
    //Split large messages into blocks of size atmost n to process
    size_t block_size = (mpz_sizeinbase(pub.n.get_mpz_t(), 2) / 8) - 1;
    vector<mpz_class> cipherBlocks;
    for (size_t i = 0; i < message.size();i+=block_size){
        string block = message.substr(i, block_size);
        mpz_class m = message_to_mpz(block);
        cipherBlocks.push_back(rsa_encrypt(m, pub));
    }
    return cipherBlocks;
}
string block_decrypt(const vector<mpz_class> &cipherBlocks,const PrivateKey &priv){
    string result;
    for(const auto &c:cipherBlocks){
        result += mpz_to_str(rsa_decrpyt_CRT(c,priv));//Combine all the deciphered blocks 
    }
    return result;
}
void RSA(const string &input,int bits){
    RSAKeyPair kp = keygen(bits);
    cout << "---------Public Key----------: " << endl;
    cout << "---->e = " << kp.pub.e << endl;
    cout << "---->n = " << kp.pub.n << endl;
    cout << "---------Private Key----------: " << endl;
    cout << "---->d = " << kp.priv.d << endl;
    cout << "---->n = " << kp.priv.n << endl;
    cout << "---->dp = " << kp.priv.dp << endl;
    cout << "---->dq = " << kp.priv.dq << endl;
    cout << "---->qinv = " << kp.priv.qinv << endl;
    vector<mpz_class> cipherBlocks = block_encrypt(input, kp.pub);
    cout << "---->Blocks: " << cipherBlocks.size()<<endl;
    cout << "---->Encrypted Blocks: " << endl;
    for (size_t i = 0; i < cipherBlocks.size();i++){
        cout << "---->Block " << i << " = " << cipherBlocks[i] << endl;
    }
    string decrypted = block_decrypt(cipherBlocks, kp.priv);
    cout << "---->Deciphered-Text = " << decrypted << endl;
    if(input==decrypted)
        cout << "-----------------MATCHED-----------------"<<endl;
    else
        cout << "-----------------FAILED-----------------" << endl;
}
int main()
{
    int choice = 1;
    while(choice){
        cout << "Enter the choice: " << endl;
        cout << "1. Encrypt-Decrypt" << endl;
        cout << "2. Leave" << endl;
        cin >> choice;
        if(choice==2)
            break;
        else if(choice==1){
            string input;
            int bits;
            cout << "Enter your text: ";
            cin.ignore();
            getline(cin, input);
            cout << "Enter bits for prime number: ";
            cin >> bits;
            RSA(input, bits);
        }
        else{
            cout << "Invalid choice" << endl;
        }
    }
    return 0;
}