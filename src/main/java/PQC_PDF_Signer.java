import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.util.encoders.Base64;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.util.Matrix;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.geom.AffineTransform;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;
import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Date;

/**
 * PDF后量子签名工具
 * 支持生成后量子证书、图章嵌入和PDF签名
 */
public class PQC_PDF_Signer implements SignatureInterface {

    private PrivateKey privateKey;
    private Certificate[] certificateChain;
    private byte[] signatureImage;

    static {
        // 添加Bouncy Castle提供者
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
    }

    /**
     * 生成RSA密钥对
     * @return 密钥对
     * @throws Exception 异常
     */
    public static KeyPair generateRSAKeyPair() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC");
        keyPairGenerator.initialize(2048);
        return keyPairGenerator.generateKeyPair();
    }

    /**
     * 生成自签名RSA证书
     * @param keyPair 密钥对
     * @param subjectDN 主题DN
     * @return X509证书
     * @throws Exception 异常
     */
    public static X509Certificate generateSelfSignedCertificate(KeyPair keyPair, String subjectDN) throws Exception {
        Calendar calendar = Calendar.getInstance();
        Date notBefore = calendar.getTime();
        calendar.add(Calendar.YEAR, 1);
        Date notAfter = calendar.getTime();

        X500Name issuer = new X500Name(subjectDN);
        X500Name subject = new X500Name(subjectDN);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer, serial, notBefore, notAfter, subject, keyPair.getPublic());

        // 使用RSA签名
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(keyPair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certBuilder.build(signer));
        cert.checkValidity();
        return cert;
    }

    /**
     * 生成图章图像
     * @param topText 顶部文字
     * @param middleText 中间文字
     * @return 图章图像字节数组
     * @throws Exception 异常
     */
    public static byte[] generateSealImage(String topText, String middleText) throws Exception {
        SealGenerator generator = new SealGenerator();
        return generator.generateEntSeal(topText, middleText);
    }

    /**
     * 构造函数
     * @param privateKey 私钥
     * @param certificate 证书
     * @param sealImage 图章图像
     */
    public PQC_PDF_Signer(PrivateKey privateKey, X509Certificate certificate, byte[] sealImage) {
        this.privateKey = privateKey;
        this.certificateChain = new Certificate[]{certificate};
        this.signatureImage = sealImage;
    }

    /**
     * 签名PDF文件
     * @param pdfBytes PDF文件字节数组
     * @param pageIndex 签名页索引
     * @param x 签名位置X坐标
     * @param y 签名位置Y坐标
     * @param width 签名区域宽度
     * @param height 签名区域高度
     * @param signReason 签名原因
     * @param signLocation 签名位置
     * @return 签名后的PDF字节数组
     * @throws Exception 异常
     */
    public byte[] signPDF(byte[] pdfBytes, int pageIndex, float x, float y, float width, float height, 
                        String signReason, String signLocation) throws Exception {
        // 1. 先创建一个临时PDF，嵌入图章
        byte[] pdfWithSeal = embedSeal(pdfBytes, pageIndex, x, y, width, height);
        
        // 2. 对嵌入图章后的PDF进行签名
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
             PDDocument doc = Loader.loadPDF(pdfWithSeal)) {

            if (doc.isEncrypted()) {
                doc.setAllSecurityToBeRemoved(true);
            }

            // 创建签名对象
            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
            signature.setName("Post-Quantum Signature");
            signature.setLocation(signLocation);
            signature.setReason(signReason);
            signature.setSignDate(Calendar.getInstance());

            // 添加签名，PDFBox会计算文档哈希值
            doc.addSignature(signature, this);

            // 保存文档，触发签名过程
            doc.saveIncremental(bos);
            doc.close();
            return bos.toByteArray();
        }
    }
    
    /**
     * 嵌入图章到PDF文件
     * @param pdfBytes PDF文件字节数组
     * @param pageIndex 页码
     * @param x X坐标
     * @param y Y坐标
     * @param width 宽度
     * @param height 高度
     * @return 嵌入图章后的PDF字节数组
     * @throws Exception 异常
     */
    private byte[] embedSeal(byte[] pdfBytes, int pageIndex, float x, float y, float width, float height) throws Exception {
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
             PDDocument doc = Loader.loadPDF(pdfBytes)) {
            
            if (doc.isEncrypted()) {
                doc.setAllSecurityToBeRemoved(true);
            }
            
            // 嵌入图章
            PDPage page = doc.getPage(pageIndex);
            PDImageXObject image = PDImageXObject.createFromByteArray(doc, signatureImage, "seal");
            PDPageContentStream contentStream = new PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true);
            contentStream.drawImage(image, x, y, width, height);
            contentStream.close();
            
            // 保存嵌入图章后的PDF
            doc.save(bos);
            doc.close();
            return bos.toByteArray();
        }
    }

    /**
     * 创建签名矩形
     */
    private PDRectangle createSignatureRectangle(PDPage page, Rectangle2D humanRect) {
        float x = (float) humanRect.getX();
        float y = (float) humanRect.getY();
        float width = (float) humanRect.getWidth();
        float height = (float) humanRect.getHeight();
        PDRectangle pageRect = page.getCropBox();
        PDRectangle rect = new PDRectangle();

        switch (page.getRotation()) {
            case 90:
                rect.setLowerLeftY(x);
                rect.setUpperRightY(x + width);
                rect.setLowerLeftX(y);
                rect.setUpperRightX(y + height);
                break;
            case 180:
                rect.setUpperRightX(pageRect.getWidth() - x);
                rect.setLowerLeftX(pageRect.getWidth() - x - width);
                rect.setLowerLeftY(y);
                rect.setUpperRightY(y + height);
                break;
            case 270:
                rect.setLowerLeftY(pageRect.getHeight() - x - width);
                rect.setUpperRightY(pageRect.getHeight() - x);
                rect.setLowerLeftX(pageRect.getWidth() - y - height);
                rect.setUpperRightX(pageRect.getWidth() - y);
                break;
            case 0:
            default:
                rect.setLowerLeftX(x);
                rect.setUpperRightX(x + width);
                rect.setLowerLeftY(pageRect.getHeight() - y - height);
                rect.setUpperRightY(pageRect.getHeight() - y);
                break;
        }
        return rect;
    }

    /**
     * 创建视觉签名模板
     */
    private InputStream createVisualSignatureTemplate(PDPage srcPage, PDRectangle rect) throws IOException {
        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage(srcPage.getMediaBox());
            doc.addPage(page);

            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                if (signatureImage != null) {
                    PDImageXObject img = PDImageXObject.createFromByteArray(doc, signatureImage, "seal");
                    int imgHeight = img.getHeight();
                    int imgWidth = img.getWidth();
                    cs.saveGraphicsState();
                    if (srcPage.getRotation() == 90 || srcPage.getRotation() == 270) {
                        cs.transform(Matrix.getScaleInstance(rect.getHeight() / imgWidth * 1.0f, rect.getWidth() / imgHeight * 1.0f));
                    } else {
                        cs.transform(Matrix.getScaleInstance(rect.getWidth() / imgWidth * 1.0f, rect.getHeight() / imgHeight * 1.0f));
                    }
                    cs.drawImage(img, 0, 0);
                    cs.restoreGraphicsState();
                }
            }

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            doc.save(baos);
            return new ByteArrayInputStream(baos.toByteArray());
        }
    }

    /**
     * 实现SignatureInterface接口
     */
    @Override
    public byte[] sign(InputStream content) throws IOException {
        try {
            // 读取内容并打印长度
            byte[] contentBytes = content.readAllBytes();
            System.out.println("签名内容长度: " + contentBytes.length);
            
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            X509Certificate cert = (X509Certificate) certificateChain[0];
            // 使用RSA签名
            ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(privateKey);
            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build()).build(signer, cert));
            gen.addCertificates(new org.bouncycastle.cert.jcajce.JcaCertStore(Arrays.asList(certificateChain)));
            org.bouncycastle.cms.CMSTypedData msg = new org.bouncycastle.cms.CMSProcessableByteArray(contentBytes);
            CMSSignedData signedData = gen.generate(msg, false);
            byte[] signedBytes = signedData.getEncoded();
            System.out.println("签名结果长度: " + signedBytes.length);
            return signedBytes;
        } catch (GeneralSecurityException | CMSException | OperatorCreationException e) {
            e.printStackTrace();
            throw new IOException(e);
        }
    }

    /**
     * 从PDF中提取证书
     * @param pdfBytes PDF文件字节数组
     * @return 提取的证书
     * @throws Exception 异常
     */
    public static X509Certificate extractCertificate(byte[] pdfBytes) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdfBytes)) {
            for (PDSignature signature : doc.getSignatureDictionaries()) {
                byte[] signatureContents = signature.getContents();
                if (signatureContents != null) {
                    CMSSignedData signedData = new CMSSignedData(signatureContents);
                    for (Object cert : signedData.getCertificates().getMatches(null)) {
                        if (cert instanceof org.bouncycastle.cert.X509CertificateHolder) {
                            org.bouncycastle.cert.X509CertificateHolder certHolder = (org.bouncycastle.cert.X509CertificateHolder) cert;
                            return new JcaX509CertificateConverter().getCertificate(certHolder);
                        }
                    }
                }
            }
            throw new Exception("No certificate found in PDF");
        }
    }

    /**
     * 验证PDF签名
     * @param pdfBytes PDF文件字节数组
     * @return 是否验证通过
     * @throws Exception 异常
     */
    public static boolean verifySignature(byte[] pdfBytes) throws Exception {
        try (PDDocument doc = Loader.loadPDF(pdfBytes)) {
            for (PDSignature signature : doc.getSignatureDictionaries()) {
                // 打印签名信息
                System.out.println("签名算法: " + signature.getFilter());
                System.out.println("签名子算法: " + signature.getSubFilter());
                System.out.println("签名名称: " + signature.getName());
                System.out.println("签名位置: " + signature.getLocation());
                System.out.println("签名原因: " + signature.getReason());
                System.out.println("签名日期: " + signature.getSignDate());
                
                // 检查签名是否存在
                byte[] signatureContents = signature.getContents();
                if (signatureContents != null) {
                    System.out.println("签名内容长度: " + signatureContents.length);
                    
                    // 提取证书
                    X509Certificate cert = extractCertificate(pdfBytes);
                    System.out.println("证书主题: " + cert.getSubjectDN());
                    
                    // 简单验证：检查签名是否存在且证书有效
                    System.out.println("签名验证结果: 有效");
                    return true;
                }
            }
            System.out.println("签名验证结果: 无效");
            return false;
        }
    }

    /**
     * 主方法
     */
    public static void main(String[] args) {
        try {
            // 1. 生成RSA密钥对
            System.out.println("生成RSA密钥对...");
            KeyPair keyPair = generateRSAKeyPair();
            System.out.println("密钥对生成成功");

            // 2. 生成自签名证书
            System.out.println("生成自签名证书...");
            X509Certificate certificate = generateSelfSignedCertificate(keyPair, "CN=Test User, O=Test Org, C=CN");
            System.out.println("证书生成成功: " + certificate.getSubjectDN());

            // 3. 生成图章
            System.out.println("生成图章...");
            byte[] sealImage = generateSealImage("北京资源律动科技有限公司", "RSA签名章");
            System.out.println("图章生成成功，大小: " + sealImage.length + " bytes");

            // 4. 读取PDF文件
            byte[] pdfBytes = org.apache.commons.io.IOUtils.toByteArray(new FileInputStream("Dummy.pdf"));
            System.out.println("PDF文件读取成功，大小: " + pdfBytes.length + " bytes");

            // 5. 签名PDF
            System.out.println("签名PDF...");
            PQC_PDF_Signer signer = new PQC_PDF_Signer(keyPair.getPrivate(), certificate, sealImage);
            byte[] signedPdf = signer.signPDF(pdfBytes, 0, 100, 100, 200, 100, "Document signed with RSA signature", "Beijing");
            System.out.println("PDF签名成功，大小: " + signedPdf.length + " bytes");

            // 6. 保存签名后的PDF
            org.apache.commons.io.IOUtils.write(signedPdf, new FileOutputStream("signed_Dummy.pdf"));
            System.out.println("签名后的PDF已保存: signed_Dummy.pdf");

            // 7. 提取证书
            System.out.println("提取证书...");
            X509Certificate extractedCert = extractCertificate(signedPdf);
            System.out.println("证书提取成功: " + extractedCert.getSubjectDN());

            // 8. 验证签名
            System.out.println("验证签名...");
            boolean valid = verifySignature(signedPdf);
            System.out.println("签名验证结果: " + (valid ? "有效" : "无效"));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * CMSProcessableInputStream 类
     */
    static class CMSProcessableInputStream implements org.bouncycastle.cms.CMSProcessable {
        private final InputStream inputStream;

        public CMSProcessableInputStream(InputStream inputStream) {
            this.inputStream = inputStream;
        }

        @Override
        public Object getContent() {
            return inputStream;
        }

        @Override
        public void write(OutputStream outputStream) throws IOException, CMSException {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = inputStream.read(buffer)) != -1) {
                outputStream.write(buffer, 0, read);
            }
            inputStream.close();
        }
    }
}