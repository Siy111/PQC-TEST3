# Java PDF后量子签章技术栈

## 核心技术组件

| 类别 | 技术/库 | 版本要求 | 用途 |
|------|---------|---------|------|
| **基础环境** | JDK | 11+ | 运行环境 |
| **依赖管理** | Maven/Gradle | 3.6+ / 7.0+ | 项目构建和依赖管理 |
| **后量子密码** | Bouncy Castle | 1.79+ | 生成后量子密钥对、证书和签名 |
| **PDF处理** | iText Core | 9.5.0+ | PDF操作、签名嵌入和验证 |
| **图像处理** | Java 2D API | 内置 | 生成图章图像 |
| **测试框架** | JUnit | 5.0+ | 单元测试 |

## 详细配置

### Maven 依赖配置（pom.xml）

```xml
<dependencies>
    <!-- Bouncy Castle 核心库 -->
    <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcprov-jdk18on</artifactId>
        <version>1.79</version>
    </dependency>
    
    <!-- Bouncy Castle PQC 库（后量子算法） -->
    <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcpqc-jdk18on</artifactId>
        <version>1.79</version>
    </dependency>
    
    <!-- iText Core -->
    <dependency>
        <groupId>com.itextpdf</groupId>
        <artifactId>itext-core</artifactId>
        <version>9.5.0</version>
    </dependency>
    
    <!-- JUnit 测试框架 -->
    <dependency>
        <groupId>org.junit.jupiter</groupId>
        <artifactId>junit-jupiter</artifactId>
        <version>5.9.1</version>
        <scope>test</scope>
    </dependency>
</dependencies>
```

## 技术组件说明

### 1. JDK 11+
- **原因**：Bouncy Castle 1.79+ 和 iText 9.5.0+ 都要求 JDK 11 或更高版本
- **优势**：提供更好的性能和安全性，支持现代 Java 特性

### 2. Bouncy Castle
- **核心功能**：
  - 支持 NIST 标准化的后量子签名算法（ML-DSA、SLH-DSA）
  - 提供密钥对生成、证书创建和管理功能
  - 与 Java keytool 兼容，便于命令行操作
- **版本选择**：1.79+（包含对 ML-DSA 和 SLH-DSA 的完整支持）

### 3. iText Core
- **核心功能**：
  - PDF 文档操作（创建、修改、签名）
  - 图章嵌入和视觉定制
  - 支持使用 Bouncy Castle 进行后量子签名
- **版本选择**：9.5.0+（包含后量子签名的概念验证实现）

### 4. Java 2D API
- **核心功能**：
  - 生成和处理图章图像
  - 支持文本、图形和图像的组合
  - 内置在 JDK 中，无需额外依赖
- **优势**：轻量、集成度高，适合生成简单到中等复杂度的图章

### 5. Maven/Gradle
- **核心功能**：
  - 依赖管理和版本控制
  - 项目构建和打包
  - 自动化测试和部署
- **选择建议**：根据团队熟悉度选择，Maven 更广泛使用

## 注意事项

1. **版本兼容性**：确保所有依赖库版本匹配，避免冲突
2. **性能优化**：后量子算法计算开销较大，需合理设计签名和验证流程
3. **标准跟进**：密切关注 PDF 协会关于后量子签名的标准更新
4. **安全实践**：遵循密钥管理最佳实践，确保私钥安全存储

## 实现流程

1. **环境搭建**：配置 JDK、Maven/Gradle 和依赖库
2. **密钥管理**：使用 Bouncy Castle 生成后量子密钥对和证书
3. **图章生成**：使用 Java 2D API 生成签名图章
4. **PDF 签名**：使用 iText 和 Bouncy Castle 实现后量子签名
5. **验证功能**：实现签名验证和证书提取

此技术栈为实现 Java PDF 后量子签章提供了完整的工具链，既满足当前需求，又为未来量子安全做好准备。