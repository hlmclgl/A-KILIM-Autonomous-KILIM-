import os, json, time, secrets, hmac, hashlib, random
import pandas as pd
import kagglehub, psutil
from Crypto.Cipher import AES, ChaCha20, Salsa20

# ==========================================
# 1. BÖLÜM: KILIM (BYTE LEVEL & OPTİMİZE)
# ==========================================
class EncryptionManager:
    def __init__(self, shared_key: bytes):
        self.hmac_key = shared_key
        self.all_bytes = list(range(256))
        
    def _generate_transformation_table(self, iv_bytes: bytes):
        hmac_digest = hmac.new(self.hmac_key, iv_bytes, hashlib.sha256).digest()
        rng = random.Random(int.from_bytes(hmac_digest[:8], 'big'))
        shuffled = self.all_bytes[:]
        rng.shuffle(shuffled)
        return {self.all_bytes[i]: shuffled[i] for i in range(256)}

    def encrypt(self, message_str: str, mode: str = "eco") -> bytes:
        iv_bytes = secrets.token_bytes(4)
        Te = self._generate_transformation_table(iv_bytes)
        msg_bytes = message_str.encode('utf-8')
        encrypted_data = bytearray()
        prev = int.from_bytes(iv_bytes, 'big') % 256
        for b in msg_bytes:
            dynamic_idx = (b + prev) % 256
            val = Te[dynamic_idx]
            encrypted_data.append(val)
            prev = val
        if mode == "secure":
            padding_len = secrets.randbelow(50) + 50
            encrypted_data.extend(secrets.token_bytes(padding_len))
        header = iv_bytes + len(msg_bytes).to_bytes(3, 'big')
        tag = hmac.new(self.hmac_key, header + encrypted_data, hashlib.sha256).digest()[:16]
        return tag + header + encrypted_data

# ==========================================
# 2. BÖLÜM: ANA SİMÜLASYON VE 8 METRİK
# ==========================================
if __name__ == "__main__":
    KEYS = {k: secrets.token_bytes(32) for k in ['k', 'aes', 'cha', 'sal']}
    manager = EncryptionManager(KEYS['k'])
    
    path = kagglehub.dataset_download("garystafford/environmental-sensor-data-132k")
    df = pd.read_csv(os.path.join(path, os.listdir(path)[0]))
    test_data = df.to_dict(orient='records')
    N = len(test_data)

    stats = {k: {'s':0,'t':0} for k in ['aes_gcm', 'chacha20', 'salsa20', 'kilim']}
    eco_count = 0
    
    print(f"Test Başlıyor: {N} paket üzerinde 8 metrik ölçülüyor...")
    psutil.cpu_percent(interval=None) # CPU ölçümünü sıfırla

    for row in test_data:
        p_str = json.dumps(row, separators=(',', ':'))
        p_bytes = p_str.encode('utf-8')
        
        # Karar Motoru
        crit = float(row.get('co', 0)) > 0.007 or row.get('motion', False)
        m = "secure" if crit else "eco"
        if m == "eco": eco_count += 1

        # 1. AES-GCM
        st = time.perf_counter()
        c_aes = AES.new(KEYS['aes'], AES.MODE_GCM)
        ct_aes, tag_aes = c_aes.encrypt_and_digest(p_bytes)
        stats['aes_gcm']['t'] += (time.perf_counter()-st)*1000
        stats['aes_gcm']['s'] += (len(c_aes.nonce) + len(tag_aes) + len(ct_aes))

        # 2. ChaCha20
        st = time.perf_counter()
        c_cha = ChaCha20.new(key=KEYS['cha'])
        ct_cha = c_cha.encrypt(p_bytes)
        stats['chacha20']['t'] += (time.perf_counter()-st)*1000
        stats['chacha20']['s'] += (8 + 16 + len(ct_cha)) 

        # 3. Salsa20
        st = time.perf_counter()
        c_sal = Salsa20.new(key=KEYS['sal'])
        ct_sal = c_sal.encrypt(p_bytes)
        stats['salsa20']['t'] += (time.perf_counter()-st)*1000
        stats['salsa20']['s'] += (8 + 16 + len(ct_sal))

        # 4. KILIM
        st = time.perf_counter()
        k_out = manager.encrypt(p_str, mode=m)
        stats['kilim']['t'] += (time.perf_counter()-st)*1000
        stats['kilim']['s'] += len(k_out)

    # Metrik Hesaplamaları
    cpu_usage = psutil.cpu_percent(interval=None)
    ram_usage = psutil.Process(os.getpid()).memory_info().rss / 1024 / 1024
    edge_watt = 5.0 # RPi4 tahmini tüketim
    co2_katsayi = 475 # gCO2/kWh

    print("\n" + "="*95)
    print(f" TÜM METRİKLERDE BENCHMARK SONUÇLARI (N={N})")
    print("="*95)
    header = f"{'Algoritma':<12} | {'Boyut(MB)':<10} | {'Süre(ms)':<10} | {'Thrput(MB/s)':<12} | {'Enerji(J)':<10} | {'CO2(mg)':<8}"
    print(header)
    print("-" * 95)

    ham_mb = sum(len(json.dumps(r, separators=(',', ':')).encode('utf-8')) for r in test_data) / 1024 / 1024

    for k in ['aes_gcm', 'chacha20', 'salsa20', 'kilim']:
        sure_sn = stats[k]['t'] / 1000
        throughput = ham_mb / sure_sn
        enerji = edge_watt * sure_sn
        co2_mg = (enerji / 3600000) * co2_katsayi * 1000 # mg cinsi
        
        row_str = f"{k.upper():<12} | {stats[k]['s']/1024/1024:<10.2f} | {stats[k]['t']:<10.2f} | {throughput:<12.2f} | {enerji:<10.4f} | {co2_mg:<8.4f}"
        print(row_str)

    print("-" * 95)
    print(f"Ortalama CPU: %{cpu_usage} | Peak RAM: {ram_usage:.2f} MB | Ham Veri: {ham_mb:.2f} MB")
    print("="*95)