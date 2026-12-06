import re, hashlib
from email import policy
from email.parser import BytesParser
URL_RE=re.compile(r'https?://[^\s<>"\')]+|(?:bit\.ly|tinyurl\.com|t\.co)/[^\s<>"\')]+',re.I)
PATTERNS=[
    ('Urgency language',10,r"urgent|immediately|within 24 hours|account.*(blocked|suspended)|expire soon|act now|time sensitive|ends soon|don't wait|final warning|உடனடியாக|அவசரம்|udane|seekiram"),
    ('OTP / credential request',20,r'\botp\b|password|pin\b|cvv|2fa code|verification code|verify your username|reset password|sign in|validate your information|ஓடிபி|கடவுச்சொல்|otp anuppunga'),
    ('Fake bank KYC',20,r'\bkyc\b|pan (card )?update|aadhaar.*(link|update)|கேஒய்சி|ஆதார்'),
    ('UPI payment scam',20,r'upi|collect request|scan (this )?qr to receive|யுபிஐ|பணம் பெற'),
    ('Courier / customs notice',15,r'customs|parcel.*(held|pending)|delivery fee|கூரியர்|சுங்கம்'),
    ('Fake job offer',15,r'work from home|registration fee|earn .*per day|வேலை வாய்ப்பு|வீட்டிலிருந்து'),
    ('Account lock / reactivation lure',30,r'profile has been (locked|restricted)|unusual activity|security violations|account may be (restricted|locked)|restore access|reactivate|remain in good standing|fraud prevention|detected a (login attempt|security alert)'),
    ('Financial / prize / loan scam',30,r'winner of a refund|selected recipient|collect your gift|claim your payment|credit card|provide your .*(ssn|routing number)|temporary loan|payment verification|stranded traveler|wire transfer|process the (sum|total)|lottery|prize'),
    ('Legal / authority threat',30,r'avoid fine|referred to the judge|prosecution|failure to respond will block|failure to respond may result in a suspension|legal action|lawsuit'),
    ('Tech support / malware lure',30,r'malware infection|install the security patch|antivirus scan|workstation.*detected|tech support'),
    ('Deceptive call-to-action',20,r'click here to view|secure link to (verify|reset)|confidential steps|do not reply to this auto-generated'),
]
def analyze_message(text):
 sig=[{'label':l,'points':n} for l,n,rx in PATTERNS if re.search(rx,text,re.I)]
 return sig,sorted(set(URL_RE.findall(text)))
def analyze_eml(raw:bytes, include_text: bool = False):
 msg=BytesParser(policy=policy.default).parsebytes(raw); text='\n'.join(str(x.get_content()) for x in msg.walk() if x.get_content_type()=='text/plain' and not x.get_filename())
 links=sorted(set(URL_RE.findall(text))); attachments=[]
 for part in msg.iter_attachments():
  data=part.get_payload(decode=True) or b''; name=part.get_filename() or 'attachment.bin'; ext=name.rsplit('.',1)[-1].lower() if '.' in name else ''
  attachments.append({'filename':name,'extension':ext,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data),'risky_extension':ext in {'exe','html','iso','docm','js','scr','hta','zip'}})
 headers={'from':str(msg.get('From','')),'reply_to':str(msg.get('Reply-To','')),'subject':str(msg.get('Subject','')),'authentication_results':str(msg.get('Authentication-Results',''))}
 headers['reply_to_mismatch']=bool(headers['reply_to'] and headers['from'] and headers['reply_to'].lower()!=headers['from'].lower())
 auth=headers['authentication_results'].lower(); headers['spf']='pass' if 'spf=pass' in auth else 'fail' if 'spf=fail' in auth else 'unknown';headers['dkim']='pass' if 'dkim=pass' in auth else 'fail' if 'dkim=fail' in auth else 'unknown';headers['dmarc']='pass' if 'dmarc=pass' in auth else 'fail' if 'dmarc=fail' in auth else 'unknown'
 sig,bodylinks=analyze_message(text+' '+str(msg.get('Subject','')));
 if headers['reply_to_mismatch']:sig.append({'label':'From and Reply-To differ','points':15})
 for k in ('spf','dkim','dmarc'):
  if headers[k]=='fail':sig.append({'label':f'{k.upper()} authentication failed','points':10})
 for a in attachments:
  if a['risky_extension']:sig.append({'label':f"Risky attachment extension: .{a['extension']}",'points':15})
 result={'headers':headers,'attachments':attachments,'signals':sig,'links':sorted(set(links+bodylinks))}
 if include_text: result['message_text']=text
 return result
