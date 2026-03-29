from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import re
import hashlib

app = FastAPI(title="Digital Shield Scam Detector with Dynamic Bloom Filter")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class MessageRequest(BaseModel):
    message: str

class AnalysisResult(BaseModel):
    risk_score: int
    status: str
    avc_matches: list[str]
    tgcn_matches: list[str]

# --- BLOOM FILTER IMPLEMENTATION ---
class BloomFilter:
    def __init__(self, size: int = 5000, hash_count: int = 3):
        self.size = size
        self.hash_count = hash_count
        self.bit_array = [False] * size
        
    def _hashes(self, item: str) -> list[int]:
        hashes = []
        for i in range(self.hash_count):
            h = hashlib.sha256(f"{item}{i}".encode()).hexdigest()
            hashes.append(int(h, 16) % self.size)
        return hashes
        
    def add(self, item: str):
        for h in self._hashes(item.lower()):
            self.bit_array[h] = True
            
    def check(self, item: str) -> bool:
        for h in self._hashes(item.lower()):
            if not self.bit_array[h]:
                return False
        return True

# Initialize Global Dynamic Bloom Filter
dynamic_scam_filter = BloomFilter()

STOPWORDS = {
    'a', 'an', 'and', 'are', 'as', 'at', 'be', 'but', 'by', 'for', 'if', 'in', 
    'into', 'is', 'it', 'no', 'not', 'of', 'on', 'or', 'such', 'that', 'the', 
    'their', 'then', 'there', 'these', 'they', 'this', 'to', 'was', 'will', 
    'with', 'you', 'your', 'my', 'i', 'me', 'we', 'us', 'please', 'hello', 
    'hi', 'hey', 'can', 'do', 'did', 'have', 'has', 'had', 'what', 'why', 'how',
    'which', 'who', 'whom', 'this', 'that', 'those', 'am', 'are', 'was', 'were',
    'be', 'been', 'being', 'have', 'has', 'had', 'having', 'do', 'does', 'did',
    'doing', 'a', 'an', 'the', 'and', 'but', 'if', 'or', 'because', 'as', 'until',
    'while', 'of', 'at', 'by', 'for', 'with', 'about', 'against', 'between',
    'into', 'through', 'during', 'before', 'after', 'above', 'below', 'to', 'from',
    'up', 'down', 'in', 'out', 'on', 'off', 'over', 'under', 'again', 'further'
}

# --- 1. AVC (Keyword Detection) ---
SCAM_KEYWORDS = ["trai", "cbi", "arrest", "urgent", "otp", "blocked", "police", "fir", "fine", "jail"]

def analyze_avc(text: str) -> list[str]:
    """Detect single scam keywords + Dynamic Bloom Filter Checks"""
    words = text.lower().split()
    matches = []
    
    # Strip punctuation
    clean_words = [re.sub(r'[^\w\s]', '', w) for w in words if w]
    
    # Check 1: Hardcoded Keywords
    for hw in SCAM_KEYWORDS:
        if hw in clean_words or hw in text.lower():
            if hw not in matches:
                matches.append(hw)
                
    # Check 2: Dynamic Bloom Filter
    for cw in clean_words:
        if len(cw) > 2 and cw not in STOPWORDS and cw not in SCAM_KEYWORDS:
            if dynamic_scam_filter.check(cw):
                threat_tag = f"[Dynamic Threat] {cw}"
                if threat_tag not in matches:
                    matches.append(threat_tag)
                                
    return list(set(matches))


# --- 2. TGCN (Conversation Pattern Simulation) ---
THREAT_PATTERNS = [
    (["urgent", "now", "immediately", "today", "fast"], ["block", "suspend", "arrest", "jail"]),
    (["cbi", "police", "trai", "customs", "fed", "officer"], ["money", "fine", "pay", "transfer", "arrest", "jail", "digital arrest"]),
    (["bank", "account", "card"], ["blocked", "suspected", "verify", "otp"])
]

def analyze_tgcn(text: str) -> list[str]:
    """Simulate graph-based conversation pattern extraction"""
    text_lower = text.lower()
    matches = []
    
    for ur_group, threat_group in THREAT_PATTERNS:
        has_urgency = any(w in text_lower for w in ur_group)
        has_threat = any(w in text_lower for w in threat_group)
        
        if has_urgency and has_threat:
            matches.append(f"Combined Urgency ({ur_group[0]}) + Threat ({threat_group[0]}) Pattern Detected")
            
    if text.isupper() and len(text) > 10:
         matches.append("Intimidation Pattern (ALL CAPS)")
         
    return matches

# --- Endpoints ---

@app.post("/analyze", response_model=AnalysisResult)
async def analyze_message(req: MessageRequest):
    message = req.message
    
    avc_matches = analyze_avc(message)
    tgcn_matches = analyze_tgcn(message)
    
    # Calculate Risk Score
    risk_score = 0
    
    # Base matches
    base_avc = [m for m in avc_matches if not m.startswith("[Dynamic")]
    dyn_avc = [m for m in avc_matches if m.startswith("[Dynamic")]
    
    # Scoring
    risk_score += len(base_avc) * 1
    risk_score += len(dyn_avc) * 2  # Dynamic hits are weighted heavily
    risk_score += len(tgcn_matches) * 2
    
    risk_score = min(risk_score, 10)
    
    if risk_score == 0:
        status = "SAFE"
    elif risk_score < 4:
        status = "SUSPICIOUS"
    else:
        status = "HIGH RISK SCAM"
        
    return AnalysisResult(
        risk_score=risk_score,
        status=status,
        avc_matches=avc_matches,
        tgcn_matches=tgcn_matches
    )

@app.post("/report")
async def report_scam(req: MessageRequest):
    """
    Ingests a reported text, strips stop words, 
    and hashes the remaining suspicious vocabulary into the Bloom Filter.
    """
    words = req.message.lower().split()
    clean_words = [re.sub(r'[^\w\s]', '', w) for w in words if w]
    
    learned_words = 0
    for w in clean_words:
        if len(w) > 2 and w not in STOPWORDS:
            dynamic_scam_filter.add(w)
            learned_words += 1
            
    return {"status": "success", "message": f"Bloom Filter adapted. Learned {learned_words} new suspicious token signatures."}
