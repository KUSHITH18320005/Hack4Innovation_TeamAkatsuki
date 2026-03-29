document.addEventListener('DOMContentLoaded', () => {
    const simInput = document.getElementById('sim-input');
    const simBtn = document.getElementById('sim-btn');
    const reportBtn = document.getElementById('report-btn');
    const toastNotif = document.getElementById('toast-notif');
    
    // UI Elements for Analysis
    const radarCircle = document.getElementById('radar-circle');
    const riskScoreEl = document.getElementById('risk-score');
    const riskStatusEl = document.getElementById('risk-status');
    const avcResultsEl = document.getElementById('avc-results');
    const tgcnResultsEl = document.getElementById('tgcn-results');
    const scanHistoryEl = document.getElementById('scan-history');
    
    // Notification UI Elements
    const notifPopup = document.getElementById('notification-popup');
    const notifText = document.getElementById('notif-text');
    const notifBadge = document.getElementById('notif-badge');

    // Emergency Lock UI Elements
    const emergencyLock = document.getElementById('emergency-lock');
    const lockTimerEl = document.getElementById('lock-timer');
    const dismissLockBtn = document.getElementById('dismiss-lock-btn');
    const cancelPaymentBtn = document.getElementById('cancel-payment-btn');
    let lockInterval;

    // Panic UI Elements
    const panicBar = document.getElementById('panic-bar');
    const panicSlider = document.getElementById('panic-slider');
    const callScreen = document.getElementById('call-screen');
    
    let lastReceivedMessage = "";
    const dynamicFallbackKeywords = new Set();
    
    // Emergency Lock Logic
    const showEmergencyLock = () => {
        emergencyLock.classList.remove('hidden');
        dismissLockBtn.disabled = true;
        let timeLeft = 30;
        lockTimerEl.innerText = timeLeft;
        
        clearInterval(lockInterval);
        lockInterval = setInterval(() => {
            timeLeft--;
            lockTimerEl.innerText = timeLeft;
            if (timeLeft <= 0) {
                clearInterval(lockInterval);
                dismissLockBtn.disabled = false;
                lockTimerEl.innerText = "0";
            }
        }, 1000);
    };

    const hideEmergencyLock = () => {
        emergencyLock.classList.add('hidden');
        clearInterval(lockInterval);
    };

    dismissLockBtn.addEventListener('click', () => {
        hideEmergencyLock();
        // User forced the payment. They might regret it. Show the panic bar.
        panicBar.classList.remove('hidden');
        panicSlider.value = 0;
    });

    cancelPaymentBtn.addEventListener('click', () => {
        hideEmergencyLock();
        setTimeout(() => alert("Transaction Successfully Aborted. Funds are safe."), 100);
    });

    // Panic Slider Mechanics
    panicSlider.addEventListener('input', (e) => {
        if (e.target.value >= 98) {
            e.target.value = 0;
            panicBar.classList.add('hidden');
            callScreen.classList.remove('hidden');
            
            // Automatically report the message to train the models!
            if (lastReceivedMessage) {
                runReportAction(lastReceivedMessage, true); // true = silent toast
            }
        }
    });

    // Snap back if not completed
    panicSlider.addEventListener('change', (e) => {
        if (e.target.value < 98) {
            e.target.value = 0;
        }
    });

    // Hackathon presentation hack: tap the timer to magically skip it
    lockTimerEl.addEventListener('click', () => {
        clearInterval(lockInterval);
        dismissLockBtn.disabled = false;
        lockTimerEl.innerText = "0";
    });

    const fallbackAnalyze = (msg) => {
        let score = 0;
        let avc = [];
        let tgcn = [];
        const lower = msg.toLowerCase();
        const keywords = ["trai", "cbi", "arrest", "urgent", "otp", "blocked", "police", "fir", "fine", "jail"];
        
        keywords.forEach(k => { if (lower.includes(k)) { avc.push(k); score += 1; } });
        
        const words = lower.replace(/[^\w\s]/gi, '').split(' ');
        words.forEach(w => {
            if (dynamicFallbackKeywords.has(w)) { avc.push(`[Dynamic Threat] ${w}`); score += 2; }
        });
        
        if ((lower.includes("urgent") || lower.includes("now") || lower.includes("today")) && 
            (lower.includes("block") || lower.includes("suspend") || lower.includes("arrest"))) {
            tgcn.push("Urgency + Threat Pattern"); score += 2;
        }
        
        if ((lower.includes("bank") || lower.includes("account")) && lower.includes("otp")) {
            tgcn.push("Account Trap"); score += 2;
        }
        
        score = Math.min(score, 10);
        let status = score === 0 ? "SAFE" : (score < 4 ? "SUSPICIOUS" : "HIGH RISK SCAM");
        return { risk_score: score, status: status, avc_matches: [...new Set(avc)], tgcn_matches: [...new Set(tgcn)] };
    };

    const processNotificationAnalysis = async (msg) => {
        notifBadge.className = 'shield-badge';
        notifBadge.innerText = '🛡️ Scanning...';
        radarCircle.className = 'radar';
        radarCircle.style.animation = "pulse 0.5s infinite alternate";

        try {
            const response = await fetch('http://127.0.0.1:8000/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: msg })
            });
            if (!response.ok) throw new Error("Backend offline");
            const data = await response.json();
            setTimeout(() => { updateUI(msg, data); }, 800);
        } catch (error) {
            console.warn("Using fallback logic", error);
            setTimeout(() => { const data = fallbackAnalyze(msg); updateUI(msg, data); }, 800);
        } finally {
            radarCircle.style.animation = "";
            simBtn.innerText = 'Send Notification';
            simBtn.disabled = false;
        }
    };

    const runReportAction = async (msg, silent = false) => {
        if (!msg) return;
        
        if (!silent) {
            reportBtn.innerText = 'Hashing...';
            reportBtn.disabled = true;
        }

        try {
            const response = await fetch('http://127.0.0.1:8000/report', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: msg })
            });
            if (!response.ok) throw new Error("Offline");
        } catch (error) {
            const words = msg.toLowerCase().replace(/[^\w\s]/gi, '').split(' ');
            words.forEach(w => { if (w.length > 2) dynamicFallbackKeywords.add(w); });
        } finally {
            if (!silent) {
                reportBtn.innerText = '🚨 Report Scam';
                reportBtn.disabled = false;
                toastNotif.classList.remove('hidden');
                setTimeout(() => { toastNotif.classList.add('hidden'); }, 3000);
            }
        }
    };

    const updateUI = (originalMsg, data) => {
        animateValue(riskScoreEl, parseInt(riskScoreEl.innerText), data.risk_score, 800);
        riskStatusEl.innerText = data.status;
        
        let themeClass = data.status === "SAFE" ? "safe" : (data.status === "SUSPICIOUS" ? "suspicious" : "danger");
        radarCircle.className = `radar ${themeClass}`;
        
        notifBadge.className = `shield-badge ${themeClass === 'safe' ? 'safe-mode' : (themeClass === 'suspicious' ? 'warn-mode' : '')}`;
        notifBadge.innerText = data.status === "SAFE" ? "🛡️ VERIFIED SAFE" : `🚨 ${data.status}`;
        
        setTimeout(() => { notifPopup.classList.add('hidden'); }, 4000);

        renderTags(avcResultsEl, data.avc_matches);
        renderTags(tgcnResultsEl, data.tgcn_matches);
        
        const historyItem = document.createElement('div');
        historyItem.className = `history-item ${themeClass}`;
        historyItem.innerHTML = `<strong>${data.status}</strong>: "${originalMsg.substring(0, 40)}..."`;
        scanHistoryEl.prepend(historyItem);

        // TRIGGER EMERGENCY LOCK if high risk or suspicious
        if (data.risk_score >= 4) {
            setTimeout(showEmergencyLock, 1500); 
        }
    };

    const renderTags = (container, matches) => {
        container.innerHTML = '';
        if (matches.length === 0) {
            container.innerHTML = '<span class="empty-state">No threats detected</span>';
            return;
        }
        matches.forEach(match => {
            const span = document.createElement('span');
            span.className = 'match-tag';
            span.innerText = typeof match === 'string' ? match.toUpperCase() : match;
            container.appendChild(span);
        });
    };

    const animateValue = (obj, start, end, duration) => {
        let startTimestamp = null;
        const step = (timestamp) => {
            if (!startTimestamp) startTimestamp = timestamp;
            const progress = Math.min((timestamp - startTimestamp) / duration, 1);
            obj.innerHTML = Math.floor(progress * (end - start) + start);
            if (progress < 1) window.requestAnimationFrame(step);
        };
        window.requestAnimationFrame(step);
    };

    simBtn.addEventListener('click', () => {
        const msg = simInput.value;
        if (!msg) return;
        lastReceivedMessage = msg;
        notifText.innerText = msg;
        notifBadge.className = "shield-badge hidden";
        notifPopup.classList.remove('hidden');
        simBtn.innerText = 'Transmitting...';
        simBtn.disabled = true;
        
        setTimeout(() => {
            notifBadge.classList.remove('hidden');
            processNotificationAnalysis(msg);
        }, 400); 
    });
    
    reportBtn.addEventListener('click', () => {
        if (!lastReceivedMessage) {
            alert("Waiting for first scan notification.");
            return;
        }
        runReportAction(lastReceivedMessage);
    });
});
