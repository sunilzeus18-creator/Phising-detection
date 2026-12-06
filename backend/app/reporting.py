from io import BytesIO
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
def pdf_report(result):
 b=BytesIO();c=canvas.Canvas(b,pagesize=letter);c.setTitle('PhishGuard Forensic Report');c.setFont('Helvetica-Bold',18);c.drawString(48,750,'PhishGuard / Screening Report');c.setFont('Helvetica',11);y=715
 for line in [f"Scan: {result.get('id')}",f"Verdict: {result.get('verdict')}",f"Risk score: {result.get('risk_score')}/100",f"Confidence: {result.get('confidence')}",'','Signals:']+[f"- {x.get('label')} (+{x.get('points')})" for x in result.get('signals',[])]:
  if y<55:c.showPage();y=750
  c.drawString(48,y,line[:110]);y-=18
 c.save();return b.getvalue()
