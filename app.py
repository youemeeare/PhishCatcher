"""
PhishCatcher - Streamlit Dashboard
Interactive web interface for phishing detection
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from main import PhishCatcher
import os
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="PhishCatcher - Phishing Detection",
    page_icon="🎣",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
    <style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .risk-critical {
        background-color: #ffebee;
        border-left-color: #f44336;
    }
    .risk-high {
        background-color: #fff3e0;
        border-left-color: #ff9800;
    }
    .risk-medium {
        background-color: #fff9c4;
        border-left-color: #ffc107;
    }
    .risk-low {
        background-color: #e8f5e9;
        border-left-color: #4caf50;
    }
    </style>
""", unsafe_allow_html=True)

# Initialize session state
if 'analysis_history' not in st.session_state:
    st.session_state.analysis_history = []

def initialize_phishcatcher():
    """Initialize PhishCatcher with caching"""
    if 'phishcatcher' not in st.session_state:
        with st.spinner("Initializing PhishCatcher..."):
            st.session_state.phishcatcher = PhishCatcher()
    return st.session_state.phishcatcher

def create_gauge_chart(probability):
    """Create a gauge chart for phishing probability"""
    
    # Determine color based on probability
    if probability >= 75:
        color = "#f44336"
    elif probability >= 50:
        color = "#ff9800"
    elif probability >= 25:
        color = "#ffc107"
    else:
        color = "#4caf50"
    
    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=probability,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': "Phishing Probability", 'font': {'size': 24}},
        delta={'reference': 50},
        gauge={
            'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "darkgray"},
            'bar': {'color': color},
            'bgcolor': "white",
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, 25], 'color': '#e8f5e9'},
                {'range': [25, 50], 'color': '#fff9c4'},
                {'range': [50, 75], 'color': '#fff3e0'},
                {'range': [75, 100], 'color': '#ffebee'}
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 75
            }
        }
    ))
    
    fig.update_layout(
        height=300,
        margin=dict(l=20, r=20, t=60, b=20)
    )
    
    return fig

def create_module_scores_chart(module_scores):
    """Create bar chart for module scores"""
    df = pd.DataFrame(list(module_scores.items()), columns=['Module', 'Score'])
    
    fig = px.bar(
        df,
        x='Score',
        y='Module',
        orientation='h',
        title="Analysis Module Scores",
        color='Score',
        color_continuous_scale=['#4caf50', '#ffc107', '#ff9800', '#f44336'],
        range_color=[0, 100]
    )
    
    fig.update_layout(
        height=300,
        xaxis_title="Score (%)",
        yaxis_title="",
        showlegend=False
    )
    
    return fig

def display_risk_badge(risk_level, probability):
    """Display risk level badge"""
    colors = {
        'CRITICAL': '#f44336',
        'HIGH': '#ff9800',
        'MEDIUM': '#ffc107',
        'LOW': '#4caf50'
    }
    
    color = colors.get(risk_level, '#gray')
    
    st.markdown(f"""
        <div style='text-align: center; padding: 1rem; background-color: {color}; 
                    color: white; border-radius: 0.5rem; font-size: 1.5rem; 
                    font-weight: bold; margin: 1rem 0;'>
            {risk_level} RISK - {probability:.1f}%
        </div>
    """, unsafe_allow_html=True)

def main():
    # Header
    st.markdown("<h1 class='main-header'>🎣 PhishCatcher</h1>", unsafe_allow_html=True)
    st.markdown("<p style='text-align: center; font-size: 1.2rem; color: #666;'>Intelligent Email & URL Phishing Detection Suite</p>", unsafe_allow_html=True)
    
    # Initialize PhishCatcher
    catcher = initialize_phishcatcher()
    
    # Sidebar
    with st.sidebar:
        st.header("⚙️ Analysis Options")
        
        analysis_type = st.radio(
            "Select Analysis Type",
            ["URL Analysis", "Email Analysis"],
            help="Choose what to analyze"
        )
        
        st.divider()
        
        generate_report = st.checkbox(
            "Generate PDF Report",
            value=False,
            help="Create a detailed PDF report of the analysis"
        )
        
        st.divider()
        
        st.header("📊 Statistics")
        st.metric("Total Analyses", len(st.session_state.analysis_history))
        
        if st.session_state.analysis_history:
            high_risk = sum(1 for x in st.session_state.analysis_history if x.get('phishing_probability', 0) >= 75)
            st.metric("High Risk Detected", high_risk)
        
        st.divider()
        
        if st.button("🗑️ Clear History"):
            st.session_state.analysis_history = []
            st.rerun()
    
    # Main content
    if analysis_type == "URL Analysis":
        st.header("🔗 URL Analysis")
        
        col1, col2 = st.columns([3, 1])
        
        with col1:
            url_input = st.text_input(
                "Enter URL to analyze",
                placeholder="https://example.com",
                help="Enter the full URL including http:// or https://"
            )
        
        with col2:
            st.markdown("<br>", unsafe_allow_html=True)
            analyze_button = st.button("🔍 Analyze URL", type="primary", use_container_width=True)
        
        # Example URLs
        with st.expander("📝 Try Sample Phishing URLs"):
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Suspicious PayPal"):
                    st.session_state.sample_url = "http://paypal-secure-login.tk/verify"
            with col2:
                if st.button("Suspicious Bank"):
                    st.session_state.sample_url = "http://192.168.1.1/banking/login"
            
            if 'sample_url' in st.session_state:
                url_input = st.session_state.sample_url
                analyze_button = True
        
        if analyze_button and url_input:
            with st.spinner("🔎 Analyzing URL... This may take a moment."):
                try:
                    results = catcher.analyze_url(url_input, generate_report=generate_report)
                    st.session_state.analysis_history.append(results)
                    
                    # Display results
                    st.success("✅ Analysis Complete!")
                    
                    # Risk assessment
                    display_risk_badge(results['risk_level'], results['phishing_probability'])
                    
                    # Charts
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.plotly_chart(
                            create_gauge_chart(results['phishing_probability']),
                            use_container_width=True
                        )
                    
                    with col2:
                        st.plotly_chart(
                            create_module_scores_chart(results['module_scores']),
                            use_container_width=True
                        )
                    
                    # ML Prediction
                    if results.get('ml_prediction'):
                        pred_color = "red" if results['ml_prediction'] == 'Phishing' else "green"
                        st.markdown(f"**🤖 ML Prediction:** <span style='color: {pred_color}; font-weight: bold;'>{results['ml_prediction']}</span>", unsafe_allow_html=True)
                    
                    # Indicators
                    st.subheader("⚠️ Detected Indicators")
                    if results['indicators']:
                        for i, indicator in enumerate(results['indicators'], 1):
                            st.warning(f"{i}. {indicator}")
                    else:
                        st.info("No significant phishing indicators detected")
                    
                    # Recommendations
                    st.subheader("💡 Recommendations")
                    prob = results['phishing_probability']
                    if prob >= 75:
                        st.error("🚫 BLOCK IMMEDIATELY - High risk of phishing. Do not access this URL.")
                        st.markdown("- Report to security team\n- Add to blocklist\n- Submit to PhishTank")
                    elif prob >= 50:
                        st.warning("⚠️ BLOCK - Likely phishing attempt. Proceed with extreme caution.")
                        st.markdown("- Verify through official channels\n- Do not enter credentials")
                    elif prob >= 25:
                        st.info("⚡ CAUTION - Some suspicious indicators found.")
                        st.markdown("- Verify legitimacy\n- Use 2FA if accessing")
                    else:
                        st.success("✅ LOW RISK - URL appears relatively safe.")
                        st.markdown("- Still exercise normal security practices\n- Verify sender/source")
                    
                    # Report download
                    if generate_report and 'report_path' in results:
                        with open(results['report_path'], 'rb') as f:
                            st.download_button(
                                label="📥 Download PDF Report",
                                data=f,
                                file_name=os.path.basename(results['report_path']),
                                mime='application/pdf'
                            )
                
                except Exception as e:
                    st.error(f"❌ Analysis failed: {str(e)}")
    
    else:  # Email Analysis
        st.header("📧 Email Analysis")
        
        uploaded_file = st.file_uploader(
            "Upload .eml file",
            type=['eml'],
            help="Upload an email file in .eml format"
        )
        
        if uploaded_file is not None:
            # Save uploaded file temporarily
            temp_path = f"temp_{uploaded_file.name}"
            with open(temp_path, 'wb') as f:
                f.write(uploaded_file.getvalue())
            
            if st.button("🔍 Analyze Email", type="primary"):
                with st.spinner("🔎 Analyzing email... This may take a moment."):
                    try:
                        results = catcher.analyze_email(temp_path, generate_report=generate_report)
                        st.session_state.analysis_history.append(results)
                        
                        # Clean up temp file
                        os.remove(temp_path)
                        
                        if 'error' in results:
                            st.error(f"❌ {results['error']}")
                        else:
                            # Display results
                            st.success("✅ Analysis Complete!")
                            
                            # Email metadata
                            st.subheader("📬 Email Information")
                            col1, col2 = st.columns(2)
                            with col1:
                                st.text_input("From", results.get('from', 'N/A'), disabled=True)
                            with col2:
                                st.text_input("Subject", results.get('subject', 'N/A'), disabled=True)
                            
                            # Risk assessment
                            display_risk_badge(results['risk_level'], results['phishing_probability'])
                            
                            # Charts
                            col1, col2 = st.columns(2)
                            
                            with col1:
                                st.plotly_chart(
                                    create_gauge_chart(results['phishing_probability']),
                                    use_container_width=True
                                )
                            
                            with col2:
                                st.plotly_chart(
                                    create_module_scores_chart(results['module_scores']),
                                    use_container_width=True
                                )
                            
                            # Embedded URLs
                            if results.get('embedded_urls'):
                                st.subheader("🔗 Embedded URLs")
                                for url in results['embedded_urls']:
                                    st.code(url, language=None)
                            
                            # Indicators
                            st.subheader("⚠️ Detected Indicators")
                            if results['indicators']:
                                for i, indicator in enumerate(results['indicators'], 1):
                                    st.warning(f"{i}. {indicator}")
                            else:
                                st.info("No significant phishing indicators detected")
                            
                            # Report download
                            if generate_report and 'report_path' in results:
                                with open(results['report_path'], 'rb') as f:
                                    st.download_button(
                                        label="📥 Download PDF Report",
                                        data=f,
                                        file_name=os.path.basename(results['report_path']),
                                        mime='application/pdf'
                                    )
                    
                    except Exception as e:
                        st.error(f"❌ Analysis failed: {str(e)}")
                        if os.path.exists(temp_path):
                            os.remove(temp_path)
    
    # Analysis History
    if st.session_state.analysis_history:
        st.divider()
        st.header("📜 Recent Analysis History")
        
        history_df = pd.DataFrame([
            {
                'Target': result['target'][:50] + '...' if len(result['target']) > 50 else result['target'],
                'Type': result['type'],
                'Risk': result['risk_level'],
                'Probability': f"{result['phishing_probability']:.1f}%",
                'Timestamp': result['timestamp']
            }
            for result in reversed(st.session_state.analysis_history[-10:])
        ])
        
        st.dataframe(history_df, use_container_width=True, hide_index=True)

if __name__ == "__main__":
    main()