"""
PhishCatcher - Report Generator Module
Generates PDF reports for phishing analysis results
"""

import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from typing import Dict, List


class ReportGenerator:
    """Generates PDF reports for phishing analysis"""
    
    def __init__(self, output_dir: str = 'reports'):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        
    def generate_report(self, analysis_data: Dict) -> str:
        """
        Generate PDF report from analysis results
        
        Args:
            analysis_data: Dictionary containing analysis results
            
        Returns:
            Path to generated PDF file
        """
        # Create filename with timestamp
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        target_name = analysis_data.get('target', 'unknown').replace('/', '_').replace(':', '_')[:50]
        filename = f"{self.output_dir}/phishing_report_{target_name}_{timestamp}.pdf"
        
        # Create PDF document
        doc = SimpleDocTemplate(filename, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        )
        
        # Title
        title = Paragraph("PhishCatcher Analysis Report", title_style)
        story.append(title)
        story.append(Spacer(1, 0.2*inch))
        
        # Metadata table
        metadata = [
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Target:', analysis_data.get('target', 'N/A')],
            ['Analysis Type:', analysis_data.get('type', 'N/A')]
        ]
        
        metadata_table = Table(metadata, colWidths=[2*inch, 4*inch])
        metadata_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ecf0f1')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey)
        ]))
        
        story.append(metadata_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Risk Assessment
        story.append(Paragraph("Risk Assessment", heading_style))
        
        probability = analysis_data.get('phishing_probability', 0)
        risk_level = self._get_risk_level(probability)
        risk_color = self._get_risk_color(risk_level)
        
        risk_data = [
            ['Phishing Probability:', f"{probability:.1f}%"],
            ['Risk Level:', risk_level]
        ]
        
        risk_table = Table(risk_data, colWidths=[2*inch, 4*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ecf0f1')),
            ('BACKGROUND', (1, 1), (1, 1), risk_color),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 1), (1, 1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey)
        ]))
        
        story.append(risk_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Indicators Found
        indicators = analysis_data.get('indicators', [])
        if indicators:
            story.append(Paragraph("Phishing Indicators Detected", heading_style))
            
            for i, indicator in enumerate(indicators, 1):
                bullet = Paragraph(f"• {indicator}", styles['Normal'])
                story.append(bullet)
                story.append(Spacer(1, 0.1*inch))
            
            story.append(Spacer(1, 0.2*inch))
        
        # Module Scores
        if 'module_scores' in analysis_data:
            story.append(Paragraph("Analysis Breakdown", heading_style))
            
            module_data = [['Module', 'Score']]
            for module, score in analysis_data['module_scores'].items():
                module_data.append([module, f"{score:.1f}%"])
            
            module_table = Table(module_data, colWidths=[3*inch, 2*inch])
            module_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#ecf0f1')])
            ]))
            
            story.append(module_table)
            story.append(Spacer(1, 0.3*inch))
        
        # Recommendations
        story.append(Paragraph("Recommendations", heading_style))
        
        recommendations = self._generate_recommendations(probability, indicators)
        for rec in recommendations:
            bullet = Paragraph(f"• {rec}", styles['Normal'])
            story.append(bullet)
            story.append(Spacer(1, 0.1*inch))
        
        story.append(Spacer(1, 0.3*inch))
        
        # Footer
        footer_text = """
        <para align=center>
        <font size=8 color='#7f8c8d'>
        This report was generated by PhishCatcher - Intelligent Phishing Detection Suite<br/>
        For questions or support, please consult your security team<br/>
        Report ID: {report_id}
        </font>
        </para>
        """.format(report_id=timestamp)
        
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph(footer_text, styles['Normal']))
        
        # Build PDF
        doc.build(story)
        
        return filename
    
    def _get_risk_level(self, probability: float) -> str:
        """Determine risk level from probability"""
        if probability >= 75:
            return "CRITICAL"
        elif probability >= 50:
            return "HIGH"
        elif probability >= 25:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_risk_color(self, risk_level: str) -> colors.Color:
        """Get color for risk level"""
        color_map = {
            "CRITICAL": colors.HexColor('#e74c3c'),
            "HIGH": colors.HexColor('#e67e22'),
            "MEDIUM": colors.HexColor('#f39c12'),
            "LOW": colors.HexColor('#27ae60')
        }
        return color_map.get(risk_level, colors.grey)
    
    def _generate_recommendations(self, probability: float, indicators: List[str]) -> List[str]:
        """Generate recommendations based on analysis"""
        recommendations = []
        
        if probability >= 75:
            recommendations.append("IMMEDIATE ACTION: Block this domain/URL immediately")
            recommendations.append("Report to security team and incident response")
            recommendations.append("Consider submitting to PhishTank (https://phishtank.org)")
            recommendations.append("Alert users who may have interacted with this threat")
        elif probability >= 50:
            recommendations.append("Block access to this URL as a precautionary measure")
            recommendations.append("Conduct further investigation before allowing access")
            recommendations.append("Monitor for similar domains in your environment")
        elif probability >= 25:
            recommendations.append("Exercise caution when accessing this URL")
            recommendations.append("Verify the legitimacy through official channels")
            recommendations.append("Do not enter sensitive information")
        else:
            recommendations.append("URL appears relatively safe, but remain vigilant")
            recommendations.append("Always verify sender identity for emails")
            recommendations.append("Use two-factor authentication when available")
        
        # Add specific recommendations based on indicators
        indicator_text = ' '.join(indicators).lower()
        
        if 'ssl' in indicator_text or 'certificate' in indicator_text:
            recommendations.append("SSL certificate issues detected - verify before trusting")
        
        if 'spf' in indicator_text or 'dkim' in indicator_text:
            recommendations.append("Email authentication failed - likely spoofed sender")
        
        if 'login' in indicator_text or 'password' in indicator_text:
            recommendations.append("Suspicious login form detected - do not enter credentials")
        
        if 'ip' in indicator_text:
            recommendations.append("IP-based URL detected - legitimate sites use domain names")
        
        return recommendations